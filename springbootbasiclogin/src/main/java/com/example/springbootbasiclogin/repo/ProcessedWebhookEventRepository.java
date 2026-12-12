package com.example.springbootbasiclogin.repo;

import com.example.springbootbasiclogin.entity.ProcessedWebhookEvent;
import org.springframework.data.r2dbc.repository.Modifying;
import org.springframework.data.r2dbc.repository.Query;
import org.springframework.data.repository.reactive.ReactiveCrudRepository;
import org.springframework.stereotype.Repository;
import reactor.core.publisher.Mono;

import java.time.ZonedDateTime;

@Repository
public interface ProcessedWebhookEventRepository extends ReactiveCrudRepository<ProcessedWebhookEvent, String> {

    Mono<Boolean> existsByEventId(String eventId);

    /**
     * Atomically claims an event ID for idempotent processing.
     * Returns 1 if inserted (first processor), or 0 if already processed (duplicate).
     */
    @Modifying
    @Query("""
            INSERT INTO processed_webhook_events (event_id, event_type, processed_at)
            VALUES (:eventId, :eventType, :processedAt)
            ON CONFLICT (event_id) DO NOTHING
            """)
    Mono<Long> insertIfAbsent(String eventId, String eventType, ZonedDateTime processedAt);

    @Modifying
    @Query("DELETE FROM processed_webhook_events WHERE processed_at < :cutoffTime")
    Mono<Long> deleteEventsOlderThan(ZonedDateTime cutoffTime);
}
