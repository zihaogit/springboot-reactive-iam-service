package com.example.springbootbasiclogin.repo;

import com.example.springbootbasiclogin.entity.BulkJobItem;
import org.springframework.data.r2dbc.repository.Modifying;
import org.springframework.data.r2dbc.repository.Query;
import org.springframework.data.repository.reactive.ReactiveCrudRepository;
import org.springframework.stereotype.Repository;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.time.ZonedDateTime;

@Repository
public interface BulkJobItemRepository extends ReactiveCrudRepository<BulkJobItem, Long> {

    Flux<BulkJobItem> findByJobIdOrderByRecordIndexAsc(String jobId);

    @Query("SELECT COUNT(*) FROM bulk_job_items WHERE job_id = :jobId AND status = :status")
    Mono<Long> countByJobIdAndStatus(String jobId, String status);

    @Query("SELECT COUNT(*) FROM bulk_job_items WHERE job_id = :jobId AND status IN ('SUCCEEDED', 'FAILED')")
    Mono<Long> countCompletedItems(String jobId);

    @Modifying
    @Query("""
            UPDATE bulk_job_items
            SET status = 'SUCCEEDED',
                attempts = attempts + 1,
                error_field = NULL,
                error_message = NULL,
                updated_at = :now
            WHERE job_id = :jobId AND record_index = :recordIndex AND status <> 'SUCCEEDED'
            """)
    Mono<Long> markItemSucceeded(String jobId, int recordIndex, ZonedDateTime now);

    @Modifying
    @Query("""
            UPDATE bulk_job_items
            SET status = 'FAILED',
                attempts = attempts + 1,
                error_field = :field,
                error_message = :message,
                updated_at = :now
            WHERE job_id = :jobId AND record_index = :recordIndex AND status NOT IN ('SUCCEEDED', 'FAILED')
            """)
    Mono<Long> markItemFailed(String jobId, int recordIndex, String field, String message, ZonedDateTime now);

    @Modifying
    @Query("""
            UPDATE bulk_job_items
            SET status = 'FAILED',
                error_field = :field,
                error_message = :message,
                updated_at = :now
            WHERE job_id = :jobId AND status = 'PENDING'
            """)
    Mono<Long> markPendingItemsFailed(String jobId, String field, String message, ZonedDateTime now);
}
