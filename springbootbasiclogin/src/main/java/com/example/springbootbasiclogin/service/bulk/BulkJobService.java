package com.example.springbootbasiclogin.service.bulk;

import com.example.springbootbasiclogin.config.ApplicationPropertiesConfig;
import com.example.springbootbasiclogin.constant.BulkJobStatus;
import com.example.springbootbasiclogin.dto.bulk.BulkJobChunkMessage;
import com.example.springbootbasiclogin.dto.bulk.BulkJobError;
import com.example.springbootbasiclogin.dto.bulk.BulkRegisterItem;
import com.example.springbootbasiclogin.dto.bulk.BulkRegisterRequest;
import com.example.springbootbasiclogin.dto.bulk.JobStatusResponse;
import com.example.springbootbasiclogin.entity.BulkJob;
import com.example.springbootbasiclogin.entity.BulkJobErrorEntity;
import com.example.springbootbasiclogin.entity.BulkJobItem;
import com.example.springbootbasiclogin.repo.BulkJobErrorRepository;
import com.example.springbootbasiclogin.repo.BulkJobItemRepository;
import com.example.springbootbasiclogin.repo.BulkJobRepository;
import com.example.springbootbasiclogin.service.audit.SecurityAuditService;
import com.example.springbootbasiclogin.service.crypto.PayloadCryptoService;
import com.example.springbootbasiclogin.service.outbox.OutboxService;
import com.example.springbootbasiclogin.util.SanitizeUtil;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.micrometer.core.instrument.MeterRegistry;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.env.Environment;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.reactive.TransactionalOperator;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.time.Duration;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Slf4j
@Service
public class BulkJobService {

    private final BulkJobRepository bulkJobRepository;
    private final BulkJobItemRepository bulkJobItemRepository;
    private final BulkJobErrorRepository bulkJobErrorRepository;
    private final BulkJobProducer bulkJobProducer;
    private final OutboxService outboxService;
    private final PayloadCryptoService payloadCryptoService;
    private final TransactionalOperator transactionalOperator;
    private final SecurityAuditService securityAuditService;
    private final ApplicationPropertiesConfig properties;
    private final ObjectMapper objectMapper;
    private final ZoneId zoneId;
    private final Environment environment;
    private final ObjectProvider<MeterRegistry> meterRegistryProvider;

    @Value("${app.kafka.topics.bulk-jobs:bulk-jobs}")
    private String bulkJobsTopic;

    public BulkJobService(
            BulkJobRepository bulkJobRepository,
            BulkJobItemRepository bulkJobItemRepository,
            BulkJobErrorRepository bulkJobErrorRepository,
            BulkJobProducer bulkJobProducer,
            OutboxService outboxService,
            PayloadCryptoService payloadCryptoService,
            TransactionalOperator transactionalOperator,
            SecurityAuditService securityAuditService,
            ApplicationPropertiesConfig properties,
            ObjectMapper objectMapper,
            ZoneId zoneId,
            Environment environment,
            ObjectProvider<MeterRegistry> meterRegistryProvider) {
        this.bulkJobRepository = bulkJobRepository;
        this.bulkJobItemRepository = bulkJobItemRepository;
        this.bulkJobErrorRepository = bulkJobErrorRepository;
        this.bulkJobProducer = bulkJobProducer;
        this.outboxService = outboxService;
        this.payloadCryptoService = payloadCryptoService;
        this.transactionalOperator = transactionalOperator;
        this.securityAuditService = securityAuditService;
        this.properties = properties;
        this.objectMapper = objectMapper;
        this.zoneId = zoneId;
        this.environment = environment;
        this.meterRegistryProvider = meterRegistryProvider;
    }

    public Mono<String> submit(BulkRegisterRequest request, String adminUsername) {
        return submit(request, adminUsername, null);
    }

    public Mono<String> submit(BulkRegisterRequest request, String adminUsername, String idempotencyKey) {
        if (idempotencyKey != null && !idempotencyKey.isBlank()) {
            return bulkJobRepository.findByIdempotencyKey(idempotencyKey)
                    .map(existing -> {
                        log.info("Idempotent submission detected for key '{}', returning existing jobId '{}'",
                                SanitizeUtil.forLog(idempotencyKey), existing.getJobId());
                        return existing.getJobId();
                    })
                    .switchIfEmpty(Mono.defer(() -> createAndEnqueueJob(request, adminUsername, idempotencyKey)
                            .onErrorResume(DataIntegrityViolationException.class, ex ->
                                    bulkJobRepository.findByIdempotencyKey(idempotencyKey)
                                            .map(BulkJob::getJobId)
                                            .switchIfEmpty(Mono.error(ex)))));
        }

        return createAndEnqueueJob(request, adminUsername, null);
    }

    /**
     * Atomically creates the BulkJob header, per-record BulkJobItem rows, and (when Kafka + Outbox
     * are active) encrypted chunk OutboxEvents inside a single PostgreSQL transaction.
     */
    private Mono<String> createAndEnqueueJob(BulkRegisterRequest request, String adminUsername, String idempotencyKey) {
        String jobId = UUID.randomUUID().toString();
        String payloadJson = serializeRedactedPayload(request);
        ZonedDateTime now = ZonedDateTime.now(zoneId);
        List<BulkRegisterItem> records = request.getRecords() != null ? request.getRecords() : List.of();
        boolean continueOnError = request.getOptions() == null || request.getOptions().isContinueOnError();

        BulkJob job = new BulkJob(
                jobId,
                idempotencyKey,
                BulkJobStatus.ACCEPTED.name(),
                adminUsername,
                now,
                records.size(),
                continueOnError,
                payloadJson
        );

        List<BulkJobItem> itemEntities = new ArrayList<>(records.size());
        for (int i = 0; i < records.size(); i++) {
            BulkRegisterItem r = records.get(i);
            itemEntities.add(BulkJobItem.builder()
                    .jobId(jobId)
                    .recordIndex(i)
                    .clientRefId(r.getClientRefId())
                    .username(r.getUsername())
                    .email(r.getEmail())
                    .status("PENDING")
                    .attempts(0)
                    .updatedAt(now)
                    .build());
        }

        boolean useTransactionalOutbox = isKafkaProfileActive() && properties.getAuth().getOutbox().isEnabled();

        Mono<String> persistenceTx = transactionalOperator.transactional(
                bulkJobRepository.save(job)
                        .thenMany(bulkJobItemRepository.saveAll(itemEntities))
                        .then(Mono.defer(() -> {
                            if (useTransactionalOutbox) {
                                List<BulkJobChunkMessage> chunks = buildEncryptedChunks(
                                        jobId, records, continueOnError, adminUsername);
                                return Flux.fromIterable(chunks)
                                        .concatMap(chunk -> outboxService.enqueue(
                                                "BULK_JOB",
                                                jobId,
                                                "BULK_JOB_CHUNK_CREATED",
                                                bulkJobsTopic,
                                                jobId + ":" + chunk.getChunkIndex(),
                                                chunk))
                                        .then();
                            }
                            return Mono.empty();
                        }))
                        .thenReturn(jobId)
        );

        return persistenceTx
                .flatMap(savedJobId -> {
                    Mono<Void> fallbackSend = useTransactionalOutbox
                            ? Mono.empty()
                            : bulkJobProducer.sendJob(savedJobId, request, adminUsername);
                    return fallbackSend
                            .then(securityAuditService.record(
                                    "BULK_JOB_SUBMITTED",
                                    adminUsername,
                                    adminUsername,
                                    savedJobId,
                                    "ACCEPTED",
                                    null,
                                    Map.of("totalRecords", records.size(), "continueOnError", continueOnError)))
                            .doOnSuccess(v -> recordMetric("bulk_jobs_submitted_total"))
                            .thenReturn(savedJobId);
                });
    }

    public List<BulkJobChunkMessage> buildEncryptedChunks(
            String jobId,
            List<BulkRegisterItem> records,
            boolean continueOnError,
            String submittedBy) {
        int chunkSize = Math.max(properties.getAuth().getBulk().getChunkSize(), 1);
        int totalChunks = Math.max(1, (int) Math.ceil((double) records.size() / chunkSize));
        List<BulkJobChunkMessage> chunks = new ArrayList<>(totalChunks);

        for (int c = 0; c < totalChunks; c++) {
            int start = c * chunkSize;
            int end = Math.min(start + chunkSize, records.size());
            List<BulkJobChunkMessage.EncryptedBulkItem> encryptedItems = new ArrayList<>(end - start);
            for (int i = start; i < end; i++) {
                BulkRegisterItem item = records.get(i);
                encryptedItems.add(BulkJobChunkMessage.EncryptedBulkItem.builder()
                        .recordIndex(i)
                        .clientRefId(item.getClientRefId())
                        .username(item.getUsername())
                        .email(item.getEmail())
                        .encryptedPassword(payloadCryptoService.encrypt(item.getPassword()))
                        .build());
            }
            chunks.add(BulkJobChunkMessage.builder()
                    .jobId(jobId)
                    .chunkIndex(c)
                    .totalChunks(totalChunks)
                    .continueOnError(continueOnError)
                    .submittedBy(submittedBy)
                    .items(encryptedItems)
                    .build());
        }
        return chunks;
    }

    /**
     * Marks a bulk job as FAILED when a chunk exhausts retries and enters the Kafka Dead Letter Topic,
     * preventing clients polling GET /api/jobs/{jobId} from waiting forever.
     */
    public Mono<Void> markJobFailedFromDlt(String jobId, String reason) {
        ZonedDateTime now = ZonedDateTime.now(zoneId);
        BulkJobErrorEntity dltError = BulkJobErrorEntity.builder()
                .jobId(jobId)
                .recordIndex(-1)
                .field("system")
                .message("Chunk routed to Dead Letter Topic: " + reason)
                .build();
        return bulkJobErrorRepository.save(dltError)
                .then(bulkJobRepository.markJobFailed(jobId, now))
                .then();
    }

    private String serializeRedactedPayload(BulkRegisterRequest request) {
        if (request == null) {
            return null;
        }
        List<BulkRegisterItem> redactedRecords = request.getRecords() == null
                ? null
                : request.getRecords().stream()
                        .map(item -> BulkRegisterItem.builder()
                                .clientRefId(item.getClientRefId())
                                .username(item.getUsername())
                                .password("[REDACTED]")
                                .email(item.getEmail())
                                .build())
                        .toList();

        BulkRegisterRequest redactedRequest = BulkRegisterRequest.builder()
                .options(request.getOptions())
                .records(redactedRecords)
                .build();

        try {
            return objectMapper.writeValueAsString(redactedRequest);
        } catch (JsonProcessingException e) {
            log.warn("Failed to serialize bulk request for audit: {}", e.getMessage());
            return null;
        }
    }

    public Mono<JobStatusResponse> getStatus(String jobId) {
        return bulkJobRepository.findById(jobId)
                .flatMap(job -> bulkJobErrorRepository.findByJobIdOrderByRecordIndexAsc(jobId)
                        .map(err -> new BulkJobError(
                                err.getRecordIndex(),
                                err.getClientRefId(),
                                err.getField(),
                                err.getMessage()
                        ))
                        .collectList()
                        .map(errorList -> JobStatusResponse.builder()
                                .jobId(job.getJobId())
                                .status(job.getStatus())
                                .submittedBy(job.getSubmittedBy())
                                .submittedAt(job.getSubmittedAt())
                                .completedAt(job.getCompletedAt())
                                .totalRecords(job.getTotalRecords())
                                .successCount(job.getSuccessCount())
                                .failCount(job.getFailCount())
                                .errors(errorList)
                                .build()
                        )
                );
    }

    public Mono<Long> cleanupStuckJobs(Duration maxDuration) {
        ZonedDateTime cutoff = ZonedDateTime.now(zoneId).minus(maxDuration);
        ZonedDateTime now = ZonedDateTime.now(zoneId);
        log.info("Running Sweeper/Reaper for stuck bulk jobs started before {}", cutoff);
        return bulkJobRepository.markStuckJobsAsFailed(cutoff, now)
                .doOnSuccess(count -> log.info("Sweeper/Reaper marked {} orphaned job(s) as FAILED", count));
    }

    private boolean isKafkaProfileActive() {
        return Arrays.asList(environment.getActiveProfiles()).contains("kafka");
    }

    private void recordMetric(String name) {
        MeterRegistry registry = meterRegistryProvider.getIfAvailable();
        if (registry != null) {
            registry.counter(name).increment();
        }
    }
}
