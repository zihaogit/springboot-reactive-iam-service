package com.example.springbootbasiclogin.service.outbox;

import com.example.springbootbasiclogin.config.ApplicationPropertiesConfig;
import com.example.springbootbasiclogin.entity.OutboxEvent;
import com.example.springbootbasiclogin.repo.OutboxEventRepository;
import io.micrometer.core.instrument.MeterRegistry;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Profile;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.reactive.TransactionalOperator;
import reactor.core.Disposable;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.time.Duration;
import java.time.ZoneId;
import java.time.ZonedDateTime;

/**
 * Reactive Transactional Outbox relay worker using PostgreSQL {@code FOR UPDATE SKIP LOCKED}
 * so multiple Kubernetes replicas safely publish pending events to Kafka without duplicates.
 */
@Component
@Profile("kafka")
@Slf4j
public class OutboxPublisherWorker {

    private final OutboxEventRepository outboxEventRepository;
    private final KafkaTemplate<String, String> kafkaTemplate;
    private final TransactionalOperator transactionalOperator;
    private final ApplicationPropertiesConfig properties;
    private final ZoneId zoneId;
    private final ObjectProvider<MeterRegistry> meterRegistryProvider;

    private Disposable pollerSubscription;

    public OutboxPublisherWorker(
            OutboxEventRepository outboxEventRepository,
            KafkaTemplate<String, String> kafkaTemplate,
            TransactionalOperator transactionalOperator,
            ApplicationPropertiesConfig properties,
            ZoneId zoneId,
            ObjectProvider<MeterRegistry> meterRegistryProvider) {
        this.outboxEventRepository = outboxEventRepository;
        this.kafkaTemplate = kafkaTemplate;
        this.transactionalOperator = transactionalOperator;
        this.properties = properties;
        this.zoneId = zoneId;
        this.meterRegistryProvider = meterRegistryProvider;
    }

    @PostConstruct
    public void start() {
        ApplicationPropertiesConfig.OutboxConfig cfg = properties.getAuth().getOutbox();
        if (!cfg.isEnabled()) {
            log.info("OutboxPublisherWorker disabled by configuration");
            return;
        }
        long intervalMs = Math.max(cfg.getPollIntervalMs(), 250L);
        this.pollerSubscription = Flux.interval(Duration.ofMillis(intervalMs), Duration.ofMillis(intervalMs))
                .onBackpressureDrop()
                .concatMap(tick -> pollAndPublishBatch()
                        .onErrorResume(err -> {
                            log.error("Outbox polling cycle failed: {}", err.getMessage());
                            return Mono.just(0);
                        }))
                .subscribe();
        log.info("Started reactive OutboxPublisherWorker (pollInterval={}ms, batchSize={})", intervalMs, cfg.getBatchSize());
    }

    @PreDestroy
    public void stop() {
        if (pollerSubscription != null && !pollerSubscription.isDisposed()) {
            pollerSubscription.dispose();
            log.info("Gracefully stopped OutboxPublisherWorker");
        }
    }

    /**
     * Locks and publishes one batch of ready outbox events atomically.
     * Exposed package/public for deterministic testing and internal manual flush.
     */
    public Mono<Integer> pollAndPublishBatch() {
        ApplicationPropertiesConfig.OutboxConfig cfg = properties.getAuth().getOutbox();
        ZonedDateTime now = ZonedDateTime.now(zoneId);

        Mono<Integer> batchWork = outboxEventRepository.lockReadyEvents(now, cfg.getBatchSize())
                .concatMap(event -> publishSingleEvent(event, cfg.getMaxAttempts()))
                .reduce(0, Integer::sum);

        return transactionalOperator.transactional(batchWork);
    }

    private Mono<Integer> publishSingleEvent(OutboxEvent event, int maxAttempts) {
        return Mono.fromFuture(() -> kafkaTemplate.send(event.getTopic(), event.getPartitionKey(), event.getPayload()))
                .flatMap(result -> outboxEventRepository.markPublished(event.getId(), ZonedDateTime.now(zoneId))
                        .doOnSuccess(v -> recordOutboxMetric("published", event.getTopic()))
                        .thenReturn(1))
                .onErrorResume(err -> {
                    int nextAttempts = event.getAttempts() + 1;
                    boolean exhausted = nextAttempts >= maxAttempts;
                    String nextStatus = exhausted ? "DEAD_LETTERED" : "FAILED";
                    long backoffSeconds = Math.min(300L, (long) Math.pow(2, Math.min(nextAttempts, 8)));
                    ZonedDateTime nextAttemptAt = ZonedDateTime.now(zoneId).plusSeconds(backoffSeconds);
                    Throwable root = err;
                    while (root.getCause() != null && root.getCause() != root) {
                        root = root.getCause();
                    }
                    String errMsg = (root.getMessage() != null && !root.getMessage().isBlank())
                            ? root.getClass().getSimpleName() + ": " + root.getMessage()
                            : (err.getMessage() != null ? err.getMessage() : err.getClass().getSimpleName());

                    log.warn("Outbox event {} -> topic '{}' publish attempt {}/{} failed: {}",
                            event.getId(), event.getTopic(), nextAttempts, maxAttempts, errMsg);
                    recordOutboxMetric(exhausted ? "dead_lettered" : "failed", event.getTopic());

                    return outboxEventRepository.markAttemptFailed(
                                    event.getId(), nextStatus, nextAttempts, nextAttemptAt, errMsg)
                            .thenReturn(0);
                });
    }

    private void recordOutboxMetric(String outcome, String topic) {
        MeterRegistry registry = meterRegistryProvider.getIfAvailable();
        if (registry != null) {
            registry.counter("outbox_events_total", "outcome", outcome, "topic", topic).increment();
        }
    }
}
