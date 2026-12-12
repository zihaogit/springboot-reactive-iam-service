package com.example.springbootbasiclogin.service.outbox;

import com.example.springbootbasiclogin.entity.OutboxEvent;
import com.example.springbootbasiclogin.repo.OutboxEventRepository;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.util.UUID;

/**
 * Persists domain events into {@code outbox_events} within the caller's reactive R2DBC transaction,
 * eliminating dual-write inconsistencies between PostgreSQL and Apache Kafka.
 */
@Service
@Slf4j
@RequiredArgsConstructor
public class OutboxService {

    private final OutboxEventRepository outboxEventRepository;
    private final ObjectMapper objectMapper;
    private final ZoneId zoneId;

    public Mono<OutboxEvent> enqueue(
            String aggregateType,
            String aggregateId,
            String eventType,
            String topic,
            String partitionKey,
            Object payloadObject) {
        try {
            String payloadJson = (payloadObject instanceof String s)
                    ? s
                    : objectMapper.writeValueAsString(payloadObject);
            OutboxEvent event = OutboxEvent.pending(
                    UUID.randomUUID().toString(),
                    aggregateType,
                    aggregateId,
                    eventType,
                    topic,
                    partitionKey,
                    payloadJson,
                    ZonedDateTime.now(zoneId));
            return outboxEventRepository.save(event);
        } catch (JsonProcessingException e) {
            return Mono.error(new IllegalStateException("Failed to serialize outbox payload", e));
        }
    }
}
