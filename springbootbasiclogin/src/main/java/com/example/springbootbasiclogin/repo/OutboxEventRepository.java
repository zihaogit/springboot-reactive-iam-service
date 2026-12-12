package com.example.springbootbasiclogin.repo;

import com.example.springbootbasiclogin.entity.OutboxEvent;
import org.springframework.data.r2dbc.repository.Modifying;
import org.springframework.data.r2dbc.repository.Query;
import org.springframework.data.repository.reactive.ReactiveCrudRepository;
import org.springframework.stereotype.Repository;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.time.ZonedDateTime;

@Repository
public interface OutboxEventRepository extends ReactiveCrudRepository<OutboxEvent, String> {

    @Query("""
            SELECT * FROM outbox_events
            WHERE status IN ('PENDING', 'FAILED')
              AND next_attempt_at <= :now
            ORDER BY created_at ASC
            LIMIT :limit
            FOR UPDATE SKIP LOCKED
            """)
    Flux<OutboxEvent> lockReadyEvents(ZonedDateTime now, int limit);

    @Modifying
    @Query("UPDATE outbox_events SET status = 'PUBLISHED', published_at = :publishedAt, last_error = NULL WHERE id = :id")
    Mono<Long> markPublished(String id, ZonedDateTime publishedAt);

    @Modifying
    @Query("""
            UPDATE outbox_events
            SET status = :status,
                attempts = :attempts,
                next_attempt_at = :nextAttemptAt,
                last_error = :lastError
            WHERE id = :id
            """)
    Mono<Long> markAttemptFailed(String id, String status, int attempts, ZonedDateTime nextAttemptAt, String lastError);

    @Modifying
    @Query("DELETE FROM outbox_events WHERE status = 'PUBLISHED' AND published_at < :cutoff")
    Mono<Long> purgePublishedOlderThan(ZonedDateTime cutoff);
}
