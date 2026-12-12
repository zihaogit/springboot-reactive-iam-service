package com.example.springbootbasiclogin.service.bulk;

import com.example.springbootbasiclogin.config.FusionAuthConfig;
import com.example.springbootbasiclogin.constant.AuthResponseCode;
import com.example.springbootbasiclogin.constant.BulkJobStatus;
import com.example.springbootbasiclogin.dto.bulk.BulkJobChunkMessage;
import com.example.springbootbasiclogin.dto.bulk.BulkRegisterItem;
import com.example.springbootbasiclogin.dto.bulk.BulkRegisterRequest;
import com.example.springbootbasiclogin.entity.BulkJob;
import com.example.springbootbasiclogin.entity.BulkJobErrorEntity;
import com.example.springbootbasiclogin.entity.BulkJobItem;
import com.example.springbootbasiclogin.entity.Users;
import com.example.springbootbasiclogin.exception.CustomException;
import com.example.springbootbasiclogin.helper.RoleSyncHelper;
import com.example.springbootbasiclogin.helper.UserStubSyncHelper;
import com.example.springbootbasiclogin.repo.BulkJobErrorRepository;
import com.example.springbootbasiclogin.repo.BulkJobItemRepository;
import com.example.springbootbasiclogin.repo.BulkJobRepository;
import com.example.springbootbasiclogin.repo.UserRepository;
import com.example.springbootbasiclogin.service.crypto.PayloadCryptoService;
import com.example.springbootbasiclogin.service.fusionauth.FusionAuthUserService;
import com.example.springbootbasiclogin.util.SanitizeUtil;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.dao.TransientDataAccessException;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
import java.util.stream.Collectors;

/**
 * Reactive processor for both chunked encrypted Kafka bulk jobs and single-process in-memory jobs.
 *
 * <p>Separates permanent business errors (recorded per item without retry) from transient
 * infrastructure errors (propagated so Kafka {@code @RetryableTopic} retries the chunk while
 * skipping already-{@code SUCCEEDED} items idempotently).</p>
 */
@Slf4j
@Service
public class BulkJobProcessor {

    private static final int BULK_CONCURRENCY = 8;

    private final BulkJobRepository bulkJobRepository;
    private final BulkJobItemRepository bulkJobItemRepository;
    private final BulkJobErrorRepository bulkJobErrorRepository;
    private final UserRepository userRepository;
    private final FusionAuthUserService fusionAuthUserService;
    private final UserStubSyncHelper userStubSyncHelper;
    private final RoleSyncHelper roleSyncHelper;
    private final PayloadCryptoService payloadCryptoService;
    private final ZoneId zoneId;
    private final ObjectProvider<MeterRegistry> meterRegistryProvider;

    public BulkJobProcessor(
            BulkJobRepository bulkJobRepository,
            BulkJobItemRepository bulkJobItemRepository,
            BulkJobErrorRepository bulkJobErrorRepository,
            UserRepository userRepository,
            FusionAuthUserService fusionAuthUserService,
            UserStubSyncHelper userStubSyncHelper,
            RoleSyncHelper roleSyncHelper,
            PayloadCryptoService payloadCryptoService,
            ZoneId zoneId,
            ObjectProvider<MeterRegistry> meterRegistryProvider) {
        this.bulkJobRepository = bulkJobRepository;
        this.bulkJobItemRepository = bulkJobItemRepository;
        this.bulkJobErrorRepository = bulkJobErrorRepository;
        this.userRepository = userRepository;
        this.fusionAuthUserService = fusionAuthUserService;
        this.userStubSyncHelper = userStubSyncHelper;
        this.roleSyncHelper = roleSyncHelper;
        this.payloadCryptoService = payloadCryptoService;
        this.zoneId = zoneId;
        this.meterRegistryProvider = meterRegistryProvider;
    }

    /**
     * Processes one encrypted chunk from Kafka idempotently using {@code bulk_job_items}.
     * Transient infrastructure errors are rethrown to trigger Kafka {@code @RetryableTopic}.
     */
    public Mono<Void> processChunk(BulkJobChunkMessage chunk) {
        long startNanos = System.nanoTime();
        String jobId = chunk.getJobId();
        List<BulkJobChunkMessage.EncryptedBulkItem> items = chunk.getItems() != null ? chunk.getItems() : List.of();
        log.info("Processing bulk job {} chunk {}/{} ({} item(s))",
                SanitizeUtil.forLog(jobId), chunk.getChunkIndex() + 1, chunk.getTotalChunks(), items.size());

        return bulkJobRepository.markProcessing(jobId, ZonedDateTime.now(zoneId))
                .then(bulkJobItemRepository.findByJobIdOrderByRecordIndexAsc(jobId)
                        .collectMap(BulkJobItem::getRecordIndex, Function.identity()))
                .flatMap(existingItemsByIndex -> {
                    boolean continueOnError = chunk.isContinueOnError();
                    AtomicBoolean stopProcessing = new AtomicBoolean(
                            !continueOnError && existingItemsByIndex.values().stream()
                                    .anyMatch(item -> "FAILED".equals(item.getStatus()))
                    );

                    Flux<Void> itemProcessing = continueOnError
                            ? Flux.fromIterable(items)
                                    .flatMap(encItem -> processEncryptedItem(
                                            jobId, encItem, existingItemsByIndex, true, stopProcessing), BULK_CONCURRENCY)
                            : Flux.fromIterable(items)
                                    .concatMap(encItem -> processEncryptedItem(
                                            jobId, encItem, existingItemsByIndex, false, stopProcessing));

                    return itemProcessing
                            .then(Mono.defer(() -> {
                                if (!continueOnError && stopProcessing.get()) {
                                    return bulkJobItemRepository.markPendingItemsFailed(
                                                    jobId,
                                                    "skipped",
                                                    "Aborted after previous record error (continueOnError=false)",
                                                    ZonedDateTime.now(zoneId))
                                            .then();
                                }
                                return Mono.empty();
                            }))
                            .then(Mono.defer(() -> refreshJobProgress(jobId)));
                })
                .doFinally(sig -> recordChunkDuration(System.nanoTime() - startNanos, sig.name()));
    }

    private Mono<Void> processEncryptedItem(
            String jobId,
            BulkJobChunkMessage.EncryptedBulkItem encItem,
            Map<Integer, BulkJobItem> existingItemsByIndex,
            boolean continueOnError,
            AtomicBoolean stopProcessing) {
        BulkJobItem existingItem = existingItemsByIndex.get(encItem.getRecordIndex());
        if (existingItem != null && ("SUCCEEDED".equals(existingItem.getStatus()) || "FAILED".equals(existingItem.getStatus()))) {
            log.debug("Skipping already-processed bulk item jobId={} index={} status={}",
                    SanitizeUtil.forLog(jobId), encItem.getRecordIndex(), existingItem.getStatus());
            return Mono.empty();
        }

        if (!continueOnError && stopProcessing.get()) {
            recordItemMetric("skipped");
            return bulkJobItemRepository.markItemFailed(
                            jobId,
                            encItem.getRecordIndex(),
                            "skipped",
                            "Aborted after previous record error (continueOnError=false)",
                            ZonedDateTime.now(zoneId))
                    .then();
        }

        String plaintextPassword = payloadCryptoService.decrypt(encItem.getEncryptedPassword());
        BulkRegisterItem registerItem = BulkRegisterItem.builder()
                .clientRefId(encItem.getClientRefId())
                .username(encItem.getUsername())
                .email(encItem.getEmail())
                .password(plaintextPassword)
                .build();

        return registerSingleRecord(registerItem)
                .then(Mono.defer(() -> bulkJobItemRepository.markItemSucceeded(
                        jobId, encItem.getRecordIndex(), ZonedDateTime.now(zoneId))))
                .doOnSuccess(v -> recordItemMetric("succeeded"))
                .then()
                .onErrorResume(err -> {
                    if (isTransientError(err)) {
                        log.warn("Transient infrastructure failure on bulk job {} item {}; propagating for Kafka retry: {}",
                                SanitizeUtil.forLog(jobId), encItem.getRecordIndex(), err.getMessage());
                        recordItemMetric("transient_retry");
                        return Mono.error(err);
                    }
                    if (!continueOnError) {
                        stopProcessing.set(true);
                    }
                    recordItemMetric("failed");
                    return recordPermanentChunkError(jobId, encItem.getRecordIndex(), registerItem, err);
                });
    }

    private Mono<Void> refreshJobProgress(String jobId) {
        return bulkJobRepository.refreshProgressAtomically(jobId, ZonedDateTime.now(zoneId)).then();
    }

    /**
     * Legacy/in-memory single-process entry point (used under {@code !kafka} profile).
     */
    public Mono<BulkJob> processJob(String jobId, BulkRegisterRequest request) {
        log.info("Starting in-memory processing for bulk job {}", SanitizeUtil.forLog(jobId));

        return bulkJobRepository.findById(jobId)
                .flatMap(job -> {
                    job.setStatus(BulkJobStatus.PROCESSING.name());
                    job.setUpdatedAt(ZonedDateTime.now(zoneId));
                    return bulkJobRepository.save(job);
                })
                .flatMap(job -> {
                    boolean continueOnError = request.getOptions() == null || request.getOptions().isContinueOnError();
                    List<BulkRegisterItem> records = request.getRecords();

                    List<String> usernames = records.stream()
                            .map(BulkRegisterItem::getUsername)
                            .filter(u -> u != null && !u.isBlank())
                            .distinct()
                            .toList();
                    List<String> emails = records.stream()
                            .map(BulkRegisterItem::getEmail)
                            .filter(e -> e != null && !e.isBlank())
                            .distinct()
                            .toList();

                    Mono<Set<String>> existingUsernamesMono = usernames.isEmpty()
                            ? Mono.just(Set.of())
                            : userRepository.findAllByUsernameIn(usernames)
                                    .map(Users::getUsername)
                                    .collect(Collectors.toSet());
                    Mono<Set<String>> existingEmailsMono = emails.isEmpty()
                            ? Mono.just(Set.of())
                            : userRepository.findAllByEmailIn(emails)
                                    .map(Users::getEmail)
                                    .collect(Collectors.toSet());

                    return Mono.zip(existingUsernamesMono, existingEmailsMono)
                            .flatMap(tuple -> {
                                Set<String> takenUsernames = ConcurrentHashMap.newKeySet();
                                takenUsernames.addAll(tuple.getT1());
                                Set<String> takenEmails = ConcurrentHashMap.newKeySet();
                                takenEmails.addAll(tuple.getT2());

                                AtomicInteger successCount = new AtomicInteger(0);
                                AtomicInteger failCount = new AtomicInteger(0);
                                AtomicBoolean stopProcessing = new AtomicBoolean(false);

                                Flux<Integer> indices = Flux.range(0, records.size());
                                Flux<Void> processing = continueOnError
                                        ? indices.flatMap(index -> executeRecord(
                                                jobId, index, records.get(index), takenUsernames, takenEmails,
                                                true, successCount, failCount, stopProcessing), BULK_CONCURRENCY)
                                        : indices.concatMap(index -> executeRecord(
                                                jobId, index, records.get(index), takenUsernames, takenEmails,
                                                false, successCount, failCount, stopProcessing));

                                return processing.then(Mono.defer(() -> {
                                    int totalSuccess = successCount.get();
                                    int totalFail = failCount.get();
                                    String finalStatus = (totalFail == 0)
                                            ? BulkJobStatus.COMPLETED.name()
                                            : (totalSuccess > 0 ? BulkJobStatus.PARTIALLY_COMPLETED.name() : BulkJobStatus.FAILED.name());
                                    ZonedDateTime now = ZonedDateTime.now(zoneId);
                                    job.setStatus(finalStatus);
                                    job.setSuccessCount(totalSuccess);
                                    job.setFailCount(totalFail);
                                    job.setCompletedAt(now);
                                    job.setUpdatedAt(now);
                                    return bulkJobRepository.save(job);
                                }));
                            });
                });
    }

    private Mono<Void> executeRecord(
            String jobId,
            int index,
            BulkRegisterItem item,
            Set<String> takenUsernames,
            Set<String> takenEmails,
            boolean continueOnError,
            AtomicInteger successCount,
            AtomicInteger failCount,
            AtomicBoolean stopProcessing) {
        if (stopProcessing.get()) {
            return Mono.empty();
        }
        if (!takenUsernames.add(item.getUsername())) {
            failCount.incrementAndGet();
            if (!continueOnError) stopProcessing.set(true);
            return recordError(jobId, index, item, new IllegalArgumentException("Username '" + item.getUsername() + "' already exists"));
        }
        if (!takenEmails.add(item.getEmail())) {
            takenUsernames.remove(item.getUsername());
            failCount.incrementAndGet();
            if (!continueOnError) stopProcessing.set(true);
            return recordError(jobId, index, item, new IllegalArgumentException("Email '" + item.getEmail() + "' already exists"));
        }
        return registerSingleRecord(item)
                .doOnSuccess(v -> successCount.incrementAndGet())
                .onErrorResume(e -> {
                    failCount.incrementAndGet();
                    if (!continueOnError) {
                        stopProcessing.set(true);
                    }
                    return recordError(jobId, index, item, e);
                });
    }

    private Mono<Void> registerSingleRecord(BulkRegisterItem item) {
        return fusionAuthUserService.registerUser(
                        item.getUsername(),
                        item.getEmail(),
                        item.getPassword(),
                        true,
                        List.of("USER"))
                .flatMap(profile -> userStubSyncHelper.upsertStub(
                                profile.getId(),
                                item.getUsername(),
                                item.getEmail(),
                                true,
                                true,
                                false,
                                profile.getLastUpdateInstant())
                        .flatMap(savedUser -> userStubSyncHelper.ensureRoles(
                                savedUser.getId(),
                                profile.getRoles(),
                                roleSyncHelper))
                        .onErrorResume(dbErr -> compensateFusionAuthCreate(profile.getId(), dbErr)));
    }

    private Mono<Void> compensateFusionAuthCreate(String fusionAuthUserId, Throwable dbErr) {
        return userRepository.findByFusionAuthUserId(fusionAuthUserId)
                .flatMap(existing -> Mono.<Void>error(dbErr))
                .switchIfEmpty(Mono.defer(() -> fusionAuthUserService.deleteUser(fusionAuthUserId, true)
                        .onErrorResume(cleanupErr -> {
                            log.warn("Compensating FusionAuth delete failed for id={}: {}",
                                    SanitizeUtil.forLog(fusionAuthUserId),
                                    SanitizeUtil.forLog(cleanupErr.getMessage()));
                            return Mono.empty();
                        })
                        .then(Mono.error(dbErr))));
    }

    public static boolean isTransientError(Throwable error) {
        if (FusionAuthConfig.isUpstreamInfrastructureFailure(error)) {
            return true;
        }
        return error instanceof TransientDataAccessException
                || error instanceof java.util.concurrent.TimeoutException;
    }

    private Mono<Void> recordPermanentChunkError(String jobId, int index, BulkRegisterItem item, Throwable error) {
        ClassifiedError classified = classifyError(item, error);
        return bulkJobItemRepository.markItemFailed(
                        jobId, index, classified.field(), classified.message(), ZonedDateTime.now(zoneId))
                .then(bulkJobErrorRepository.save(BulkJobErrorEntity.builder()
                        .jobId(jobId)
                        .recordIndex(index)
                        .clientRefId(item.getClientRefId())
                        .field(classified.field())
                        .message(classified.message())
                        .build()))
                .then();
    }

    private Mono<Void> recordError(String jobId, int index, BulkRegisterItem item, Throwable error) {
        ClassifiedError classified = classifyError(item, error);
        return bulkJobErrorRepository.save(BulkJobErrorEntity.builder()
                .jobId(jobId)
                .recordIndex(index)
                .clientRefId(item.getClientRefId())
                .field(classified.field())
                .message(classified.message())
                .build()).then();
    }

    private record ClassifiedError(String field, String message) {}

    private ClassifiedError classifyError(BulkRegisterItem item, Throwable error) {
        String field = "unknown";
        String message = error.getMessage();

        if (error instanceof CustomException ce) {
            AuthResponseCode code = ce.getAuthResponseCode();
            if (code == AuthResponseCode.AUTH_000109_USER_IS_REGISTERED) {
                field = "username";
                message = "Username '" + item.getUsername() + "' already exists";
            } else if (code == AuthResponseCode.AUTH_000107_EMAIL_REGISTERED_BEFORE) {
                field = "email";
                message = "Email '" + item.getEmail() + "' already exists";
            } else if (code == AuthResponseCode.AUTH_000102_PASSWORD_POLICY_VIOLATION) {
                field = "password";
                message = "Password policy is not satisfied";
            } else if (message == null) {
                message = code.getCode();
            }
        }

        if (message == null) {
            message = "Processing error";
        }

        if ("unknown".equals(field)) {
            String lower = message.toLowerCase();
            if (lower.contains("username")) {
                field = "username";
            } else if (lower.contains("email")) {
                field = "email";
            } else if (lower.contains("password")) {
                field = "password";
            }
        }
        return new ClassifiedError(field, message);
    }

    private void recordItemMetric(String outcome) {
        MeterRegistry registry = meterRegistryProvider.getIfAvailable();
        if (registry != null) {
            registry.counter("bulk_job_items_total", "outcome", outcome).increment();
        }
    }

    private void recordChunkDuration(long nanos, String signal) {
        MeterRegistry registry = meterRegistryProvider.getIfAvailable();
        if (registry != null) {
            Timer.builder("bulk_job_chunk_duration_seconds")
                    .tag("signal", signal)
                    .register(registry)
                    .record(nanos, TimeUnit.NANOSECONDS);
        }
    }
}
