package com.example.springbootbasiclogin.service.bulk;

import io.github.resilience4j.circuitbreaker.CircuitBreaker;
import io.micrometer.core.instrument.MeterRegistry;
import jakarta.annotation.PostConstruct;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Profile;
import org.springframework.kafka.config.KafkaListenerEndpointRegistry;
import org.springframework.kafka.listener.MessageListenerContainer;
import org.springframework.stereotype.Component;

/**
 * Bridges Resilience4j's FusionAuth Circuit Breaker to Spring Kafka listener containers:
 * <ul>
 *   <li>When FusionAuth's circuit transitions to {@code OPEN}, pauses bulk-job Kafka consumers so
 *       messages safely accumulate in Kafka partitions instead of flooding the Dead Letter Topic.</li>
 *   <li>When the circuit transitions back to {@code HALF_OPEN} or {@code CLOSED}, resumes consumers
 *       so the buffered backlog drains automatically.</li>
 * </ul>
 */
@Component
@Profile("kafka")
@Slf4j
public class KafkaCircuitBreakerBridge {

    public static final String BULK_LISTENER_ID = "bulkJobListener";
    private static final String BULK_RETRY_PREFIX = BULK_LISTENER_ID + "-retry-";

    private final CircuitBreaker fusionAuthCircuitBreaker;
    private final ObjectProvider<KafkaListenerEndpointRegistry> registryProvider;
    private final ObjectProvider<MeterRegistry> meterRegistryProvider;

    public KafkaCircuitBreakerBridge(
            CircuitBreaker fusionAuthCircuitBreaker,
            ObjectProvider<KafkaListenerEndpointRegistry> registryProvider,
            ObjectProvider<MeterRegistry> meterRegistryProvider) {
        this.fusionAuthCircuitBreaker = fusionAuthCircuitBreaker;
        this.registryProvider = registryProvider;
        this.meterRegistryProvider = meterRegistryProvider;
    }

    @PostConstruct
    public void registerListener() {
        fusionAuthCircuitBreaker.getEventPublisher().onStateTransition(event -> {
            CircuitBreaker.State toState = event.getStateTransition().getToState();
            if (toState == CircuitBreaker.State.OPEN || toState == CircuitBreaker.State.FORCED_OPEN) {
                pauseManagedContainers();
            } else if (toState == CircuitBreaker.State.HALF_OPEN || toState == CircuitBreaker.State.CLOSED) {
                resumeManagedContainers();
            }
        });
    }

    public void pauseManagedContainers() {
        KafkaListenerEndpointRegistry registry = registryProvider.getIfAvailable();
        if (registry == null) {
            return;
        }
        for (String id : registry.getListenerContainerIds()) {
            if (!isManagedBulkContainer(id)) {
                continue;
            }
            MessageListenerContainer container = registry.getListenerContainer(id);
            if (container != null && !container.isContainerPaused()) {
                container.pause();
                log.warn("Paused Kafka listener container '{}' because FusionAuth Circuit Breaker is OPEN", id);
                recordTransitionMetric("paused", id);
            }
        }
    }

    public void resumeManagedContainers() {
        KafkaListenerEndpointRegistry registry = registryProvider.getIfAvailable();
        if (registry == null) {
            return;
        }
        for (String id : registry.getListenerContainerIds()) {
            if (!isManagedBulkContainer(id)) {
                continue;
            }
            MessageListenerContainer container = registry.getListenerContainer(id);
            if (container != null && container.isContainerPaused()) {
                container.resume();
                log.info("Resumed Kafka listener container '{}' after FusionAuth Circuit Breaker recovery", id);
                recordTransitionMetric("resumed", id);
            }
        }
    }

    static boolean isManagedBulkContainer(String id) {
        return id != null && (BULK_LISTENER_ID.equals(id) || id.startsWith(BULK_RETRY_PREFIX));
    }

    private void recordTransitionMetric(String action, String listenerId) {
        MeterRegistry registry = meterRegistryProvider.getIfAvailable();
        if (registry != null) {
            registry.counter("kafka_consumer_circuit_breaker_events_total",
                    "action", action,
                    "listener", listenerId).increment();
        }
    }
}
