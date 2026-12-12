package com.example.springbootbasiclogin.service.bulk;

import com.example.springbootbasiclogin.config.ApplicationPropertiesConfig;
import com.example.springbootbasiclogin.config.KafkaConfig;
import com.example.springbootbasiclogin.constant.AuthResponseCode;
import com.example.springbootbasiclogin.dto.bulk.BulkJobChunkMessage;
import com.example.springbootbasiclogin.dto.bulk.BulkOptions;
import com.example.springbootbasiclogin.dto.bulk.BulkRegisterItem;
import com.example.springbootbasiclogin.dto.bulk.BulkRegisterRequest;
import com.example.springbootbasiclogin.entity.BulkJob;
import com.example.springbootbasiclogin.entity.OutboxEvent;
import com.example.springbootbasiclogin.exception.CustomException;
import com.example.springbootbasiclogin.helper.RoleSyncHelper;
import com.example.springbootbasiclogin.helper.UserStubSyncHelper;
import com.example.springbootbasiclogin.repo.BulkJobErrorRepository;
import com.example.springbootbasiclogin.repo.BulkJobItemRepository;
import com.example.springbootbasiclogin.repo.BulkJobRepository;
import com.example.springbootbasiclogin.repo.OutboxEventRepository;
import com.example.springbootbasiclogin.repo.UserRepository;
import com.example.springbootbasiclogin.service.audit.SecurityAuditService;
import com.example.springbootbasiclogin.service.crypto.PayloadCryptoService;
import com.example.springbootbasiclogin.service.fusionauth.FusionAuthUserService;
import com.example.springbootbasiclogin.service.outbox.OutboxPublisherWorker;
import com.example.springbootbasiclogin.service.outbox.OutboxService;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.resilience4j.circuitbreaker.CircuitBreaker;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.kafka.config.KafkaListenerEndpointRegistry;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.kafka.listener.MessageListenerContainer;
import org.springframework.kafka.support.SendResult;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.transaction.reactive.TransactionalOperator;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.time.ZoneId;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CompletableFuture;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class BulkJobOutboxAndProcessorTest {

    @Mock private BulkJobRepository bulkJobRepository;
    @Mock private BulkJobItemRepository bulkJobItemRepository;
    @Mock private BulkJobErrorRepository bulkJobErrorRepository;
    @Mock private BulkJobProducer bulkJobProducer;
    @Mock private OutboxService outboxService;
    @Mock private TransactionalOperator transactionalOperator;
    @Mock private SecurityAuditService securityAuditService;
    @Mock private UserRepository userRepository;
    @Mock private FusionAuthUserService fusionAuthUserService;
    @Mock private UserStubSyncHelper userStubSyncHelper;
    @Mock private RoleSyncHelper roleSyncHelper;

    private PayloadCryptoService cryptoService;
    private BulkJobService bulkJobService;
    private BulkJobProcessor bulkJobProcessor;
    private ObjectMapper objectMapper;

    @BeforeEach
    void setUp() {
        objectMapper = new ObjectMapper();
        ApplicationPropertiesConfig props = new ApplicationPropertiesConfig();
        props.getAuth().getJwt().setSecret("super-secret-signing-key-with-at-least-32-bytes!");
        props.getAuth().getBulk().setEncryptionKey("bulk-aes-256-gcm-dedicated-key-32-bytes!");
        props.getAuth().getBulk().setChunkSize(2);
        props.getAuth().getOutbox().setEnabled(true);

        cryptoService = new PayloadCryptoService(props);
        MockEnvironment env = new MockEnvironment();
        env.setActiveProfiles("kafka");

        lenient().when(transactionalOperator.transactional(any(Mono.class)))
                .thenAnswer(inv -> inv.getArgument(0));
        lenient().when(securityAuditService.record(any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(Mono.empty());

        ObjectProvider<io.micrometer.core.instrument.MeterRegistry> meterProvider = new ObjectProvider<>() {
            private final SimpleMeterRegistry reg = new SimpleMeterRegistry();
            @Override public io.micrometer.core.instrument.MeterRegistry getObject(Object... args) { return reg; }
            @Override public io.micrometer.core.instrument.MeterRegistry getIfAvailable() { return reg; }
            @Override public io.micrometer.core.instrument.MeterRegistry getIfUnique() { return reg; }
            @Override public io.micrometer.core.instrument.MeterRegistry getObject() { return reg; }
        };

        bulkJobService = new BulkJobService(
                bulkJobRepository, bulkJobItemRepository, bulkJobErrorRepository,
                bulkJobProducer, outboxService, cryptoService, transactionalOperator,
                securityAuditService, props, objectMapper, ZoneId.of("UTC"), env, meterProvider);

        bulkJobProcessor = new BulkJobProcessor(
                bulkJobRepository, bulkJobItemRepository, bulkJobErrorRepository,
                userRepository, fusionAuthUserService, userStubSyncHelper, roleSyncHelper,
                cryptoService, ZoneId.of("UTC"), meterProvider);
    }

    @Test
    void submitEncryptsPasswordsInChunkedOutboxEventsAndRedactsDbPayload() throws Exception {
        BulkRegisterRequest req = BulkRegisterRequest.builder()
                .options(new BulkOptions(true))
                .records(List.of(
                        new BulkRegisterItem("R1", "u1", "PlaintextPass1!", "u1@example.com"),
                        new BulkRegisterItem("R2", "u2", "PlaintextPass2!", "u2@example.com"),
                        new BulkRegisterItem("R3", "u3", "PlaintextPass3!", "u3@example.com")
                ))
                .build();

        when(bulkJobRepository.save(any(BulkJob.class))).thenAnswer(inv -> Mono.just(inv.getArgument(0)));
        when(bulkJobItemRepository.saveAll(anyList())).thenReturn(Flux.empty());
        when(outboxService.enqueue(any(), any(), any(), any(), any(), any())).thenReturn(Mono.just(new OutboxEvent()));

        StepVerifier.create(bulkJobService.submit(req, "admin", null))
                .assertNext(jobId -> assertThat(jobId).isNotBlank())
                .verifyComplete();

        // 1. DB payload must be redacted
        ArgumentCaptor<BulkJob> jobCaptor = ArgumentCaptor.forClass(BulkJob.class);
        verify(bulkJobRepository).save(jobCaptor.capture());
        assertThat(jobCaptor.getValue().getPayloadJson()).doesNotContain("PlaintextPass1!");
        assertThat(jobCaptor.getValue().getPayloadJson()).contains("[REDACTED]");

        // 2. Outbox must receive 2 chunks (chunkSize=2 for 3 items) with AES-GCM encrypted passwords!
        ArgumentCaptor<Object> payloadCaptor = ArgumentCaptor.forClass(Object.class);
        verify(outboxService, times(2)).enqueue(
                eq("BULK_JOB"), anyString(), eq("BULK_JOB_CHUNK_CREATED"), any(), anyString(), payloadCaptor.capture());

        for (Object chunkObj : payloadCaptor.getAllValues()) {
            String serialized = objectMapper.writeValueAsString(chunkObj);
            assertThat(serialized).doesNotContain("PlaintextPass");
            assertThat(serialized).contains("enc:v1:");
        }
    }

    @Test
    void transientIdpErrorPropagatesForKafkaRetryWhilePermanentErrorIsRecorded() {
        BulkJobChunkMessage chunk = BulkJobChunkMessage.builder()
                .jobId("job-1")
                .chunkIndex(0)
                .totalChunks(1)
                .continueOnError(true)
                .items(List.of(BulkJobChunkMessage.EncryptedBulkItem.builder()
                        .recordIndex(0)
                        .username("u1")
                        .email("u1@example.com")
                        .encryptedPassword(cryptoService.encrypt("Pass123!"))
                        .build()))
                .build();

        when(bulkJobRepository.markProcessing(eq("job-1"), any())).thenReturn(Mono.just(1L));
        when(bulkJobItemRepository.findByJobIdOrderByRecordIndexAsc("job-1")).thenReturn(Flux.empty());
        when(fusionAuthUserService.registerUser(eq("u1"), eq("u1@example.com"), eq("Pass123!"), eq(true), anyList()))
                .thenReturn(Mono.error(new CustomException(AuthResponseCode.AUTH_000503_SERVICE_UNAVAILABLE)));

        // Transient 503 MUST propagate so Kafka @RetryableTopic retries the chunk
        StepVerifier.create(bulkJobProcessor.processChunk(chunk))
                .expectErrorMatches(err -> err instanceof CustomException ce
                        && ce.getAuthResponseCode() == AuthResponseCode.AUTH_000503_SERVICE_UNAVAILABLE)
                .verify();

        // Permanent business error (duplicate username) must NOT throw — recorded cleanly in DB
        when(fusionAuthUserService.registerUser(eq("u1"), eq("u1@example.com"), eq("Pass123!"), eq(true), anyList()))
                .thenReturn(Mono.error(new CustomException(AuthResponseCode.AUTH_000109_USER_IS_REGISTERED)));
        when(bulkJobItemRepository.markItemFailed(eq("job-1"), eq(0), eq("username"), anyString(), any()))
                .thenReturn(Mono.just(1L));
        when(bulkJobErrorRepository.save(any())).thenAnswer(inv -> Mono.just(inv.getArgument(0)));
        when(bulkJobRepository.refreshProgressAtomically(eq("job-1"), any()))
                .thenReturn(Mono.just(1L));

        StepVerifier.create(bulkJobProcessor.processChunk(chunk))
                .verifyComplete();

        verify(bulkJobItemRepository).markItemFailed(eq("job-1"), eq(0), eq("username"), anyString(), any());
        verify(bulkJobRepository).refreshProgressAtomically(eq("job-1"), any());
    }

    @Test
    void continueOnErrorFalseStopsRemainingChunkItemsAndFinalizesAtomically() {
        BulkJobChunkMessage chunk = BulkJobChunkMessage.builder()
                .jobId("job-stop")
                .chunkIndex(0)
                .totalChunks(1)
                .continueOnError(false)
                .items(List.of(
                        BulkJobChunkMessage.EncryptedBulkItem.builder()
                                .recordIndex(0)
                                .username("baduser")
                                .email("bad@example.com")
                                .encryptedPassword(cryptoService.encrypt("Pass123!"))
                                .build(),
                        BulkJobChunkMessage.EncryptedBulkItem.builder()
                                .recordIndex(1)
                                .username("nextuser")
                                .email("next@example.com")
                                .encryptedPassword(cryptoService.encrypt("Pass456!"))
                                .build()
                ))
                .build();

        when(bulkJobRepository.markProcessing(eq("job-stop"), any())).thenReturn(Mono.just(1L));
        when(bulkJobItemRepository.findByJobIdOrderByRecordIndexAsc("job-stop")).thenReturn(Flux.empty());
        when(fusionAuthUserService.registerUser(eq("baduser"), eq("bad@example.com"), eq("Pass123!"), eq(true), anyList()))
                .thenReturn(Mono.error(new CustomException(AuthResponseCode.AUTH_000109_USER_IS_REGISTERED)));
        when(bulkJobItemRepository.markItemFailed(eq("job-stop"), anyInt(), anyString(), anyString(), any()))
                .thenReturn(Mono.just(1L));
        when(bulkJobItemRepository.markPendingItemsFailed(eq("job-stop"), eq("skipped"), anyString(), any()))
                .thenReturn(Mono.just(0L));
        when(bulkJobErrorRepository.save(any())).thenAnswer(inv -> Mono.just(inv.getArgument(0)));
        when(bulkJobRepository.refreshProgressAtomically(eq("job-stop"), any())).thenReturn(Mono.just(1L));

        StepVerifier.create(bulkJobProcessor.processChunk(chunk))
                .verifyComplete();

        // Second item must NEVER hit FusionAuth and must be marked skipped/failed
        verify(fusionAuthUserService, never())
                .registerUser(eq("nextuser"), anyString(), anyString(), eq(true), anyList());
        verify(bulkJobItemRepository).markItemFailed(eq("job-stop"), eq(1), eq("skipped"), anyString(), any());
        verify(bulkJobItemRepository).markPendingItemsFailed(eq("job-stop"), eq("skipped"), anyString(), any());
        verify(bulkJobRepository).refreshProgressAtomically(eq("job-stop"), any());
    }

    @Test
    @SuppressWarnings("unchecked")
    void outboxPublisherWorkerCountsPublishedEventsAndSurvivesSyncKafkaThrow() {
        OutboxEventRepository outboxRepo = mock(OutboxEventRepository.class);
        KafkaTemplate<String, String> kafkaTemplate = mock(KafkaTemplate.class);
        ApplicationPropertiesConfig props = new ApplicationPropertiesConfig();
        props.getAuth().getOutbox().setBatchSize(10);
        props.getAuth().getOutbox().setMaxAttempts(5);

        OutboxEvent failingEvent = OutboxEvent.pending(
                "evt-1", "BULK_JOB", "job-1", "BULK_JOB_CHUNK_CREATED",
                "bulk-jobs", "job-1:0", "{}", java.time.ZonedDateTime.now(ZoneId.of("UTC")));
        OutboxEvent okEvent = OutboxEvent.pending(
                "evt-2", "BULK_JOB", "job-1", "BULK_JOB_CHUNK_CREATED",
                "bulk-jobs", "job-1:1", "{}", java.time.ZonedDateTime.now(ZoneId.of("UTC")));

        when(outboxRepo.lockReadyEvents(any(), eq(10))).thenReturn(Flux.just(failingEvent, okEvent));
        when(kafkaTemplate.send("bulk-jobs", "job-1:0", "{}"))
                .thenThrow(new RuntimeException("Synchronous broker metadata error"));
        when(kafkaTemplate.send("bulk-jobs", "job-1:1", "{}"))
                .thenReturn(CompletableFuture.completedFuture(mock(SendResult.class)));
        when(outboxRepo.markAttemptFailed(eq("evt-1"), eq("FAILED"), eq(1), any(), anyString()))
                .thenReturn(Mono.just(1L));
        when(outboxRepo.markPublished(eq("evt-2"), any())).thenReturn(Mono.just(1L));

        OutboxPublisherWorker worker = new OutboxPublisherWorker(
                outboxRepo, kafkaTemplate, transactionalOperator, props, ZoneId.of("UTC"),
                new ObjectProvider<>() {
                    private final SimpleMeterRegistry reg = new SimpleMeterRegistry();
                    @Override public io.micrometer.core.instrument.MeterRegistry getObject(Object... args) { return reg; }
                    @Override public io.micrometer.core.instrument.MeterRegistry getIfAvailable() { return reg; }
                    @Override public io.micrometer.core.instrument.MeterRegistry getIfUnique() { return reg; }
                    @Override public io.micrometer.core.instrument.MeterRegistry getObject() { return reg; }
                });

        StepVerifier.create(worker.pollAndPublishBatch())
                .expectNext(1)
                .verifyComplete();

        verify(outboxRepo).markAttemptFailed(eq("evt-1"), eq("FAILED"), eq(1), any(), anyString());
        verify(outboxRepo).markPublished(eq("evt-2"), any());
    }

    @Test
    void kafkaCircuitBreakerBridgePausesAndResumesMainAndRetryContainersOnly() {
        KafkaListenerEndpointRegistry registry = mock(KafkaListenerEndpointRegistry.class);
        MessageListenerContainer main = mock(MessageListenerContainer.class);
        MessageListenerContainer retry0 = mock(MessageListenerContainer.class);
        MessageListenerContainer retry1 = mock(MessageListenerContainer.class);
        MessageListenerContainer dlt = mock(MessageListenerContainer.class);
        MessageListenerContainer webhook = mock(MessageListenerContainer.class);

        when(registry.getListenerContainerIds()).thenReturn(Set.of(
                "bulkJobListener", "bulkJobListener-retry-0", "bulkJobListener-retry-1",
                "bulkJobListener-dead-letter", "webhookEventListener"));
        when(registry.getListenerContainer("bulkJobListener")).thenReturn(main);
        when(registry.getListenerContainer("bulkJobListener-retry-0")).thenReturn(retry0);
        when(registry.getListenerContainer("bulkJobListener-retry-1")).thenReturn(retry1);

        ObjectProvider<KafkaListenerEndpointRegistry> regProvider = new ObjectProvider<>() {
            @Override public KafkaListenerEndpointRegistry getObject(Object... args) { return registry; }
            @Override public KafkaListenerEndpointRegistry getIfAvailable() { return registry; }
            @Override public KafkaListenerEndpointRegistry getIfUnique() { return registry; }
            @Override public KafkaListenerEndpointRegistry getObject() { return registry; }
        };
        ObjectProvider<io.micrometer.core.instrument.MeterRegistry> meterProvider = new ObjectProvider<>() {
            @Override public io.micrometer.core.instrument.MeterRegistry getObject(Object... args) { return null; }
            @Override public io.micrometer.core.instrument.MeterRegistry getIfAvailable() { return null; }
            @Override public io.micrometer.core.instrument.MeterRegistry getIfUnique() { return null; }
            @Override public io.micrometer.core.instrument.MeterRegistry getObject() { return null; }
        };

        KafkaCircuitBreakerBridge bridge = new KafkaCircuitBreakerBridge(
                CircuitBreaker.ofDefaults("fusionauth"), regProvider, meterProvider);

        when(main.isContainerPaused()).thenReturn(false);
        when(retry0.isContainerPaused()).thenReturn(false);
        when(retry1.isContainerPaused()).thenReturn(false);
        bridge.pauseManagedContainers();

        verify(main).pause();
        verify(retry0).pause();
        verify(retry1).pause();
        verify(dlt, never()).pause();
        verify(webhook, never()).pause();

        when(main.isContainerPaused()).thenReturn(true);
        when(retry0.isContainerPaused()).thenReturn(true);
        when(retry1.isContainerPaused()).thenReturn(true);
        bridge.resumeManagedContainers();

        verify(main).resume();
        verify(retry0).resume();
        verify(retry1).resume();
    }

    @Test
    void kafkaConfigConstructsValidProducerAndConsumerWithoutConfigException() {
        KafkaConfig kafkaConfig = new KafkaConfig();
        ReflectionTestUtils.setField(kafkaConfig, "bootstrapServers", "localhost:9092");
        ReflectionTestUtils.setField(kafkaConfig, "defaultGroupId", "bulk-job-group");

        try (var producer = kafkaConfig.producerFactory().createProducer()) {
            assertThat(producer).isNotNull();
        }
        try (var consumer = kafkaConfig.consumerFactory().createConsumer()) {
            assertThat(consumer).isNotNull();
        }
    }
}
