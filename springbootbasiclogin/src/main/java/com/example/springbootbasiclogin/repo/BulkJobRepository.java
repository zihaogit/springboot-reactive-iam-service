package com.example.springbootbasiclogin.repo;

import com.example.springbootbasiclogin.entity.BulkJob;
import org.springframework.data.r2dbc.repository.Modifying;
import org.springframework.data.r2dbc.repository.Query;
import org.springframework.data.repository.reactive.ReactiveCrudRepository;
import org.springframework.stereotype.Repository;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.time.ZonedDateTime;

@Repository
public interface BulkJobRepository extends ReactiveCrudRepository<BulkJob, String> {

    Mono<BulkJob> findByIdempotencyKey(String idempotencyKey);

    @Query("SELECT * FROM bulk_jobs WHERE status IN ('ACCEPTED', 'PROCESSING') AND submitted_at < :cutoff")
    Flux<BulkJob> findStuckProcessingJobs(ZonedDateTime cutoff);

    @Modifying
    @Query("""
            UPDATE bulk_jobs
            SET status = 'FAILED', completed_at = :now, updated_at = :now
            WHERE status IN ('ACCEPTED', 'PROCESSING') AND submitted_at < :cutoff
            """)
    Mono<Long> markStuckJobsAsFailed(ZonedDateTime cutoff, ZonedDateTime now);

    @Modifying
    @Query("""
            UPDATE bulk_jobs
            SET status = 'PROCESSING', updated_at = :now
            WHERE job_id = :jobId AND status = 'ACCEPTED'
            """)
    Mono<Long> markProcessing(String jobId, ZonedDateTime now);

    @Modifying
    @Query("""
            UPDATE bulk_jobs
            SET status = 'FAILED', completed_at = :now, updated_at = :now
            WHERE job_id = :jobId AND status IN ('ACCEPTED', 'PROCESSING')
            """)
    Mono<Long> markJobFailed(String jobId, ZonedDateTime now);

    @Modifying
    @Query("""
            UPDATE bulk_jobs bj
            SET success_count = stats.succeeded,
                fail_count = stats.failed,
                status = CASE
                    WHEN (stats.succeeded + stats.failed) >= bj.total_records THEN
                        CASE
                            WHEN stats.failed = 0 THEN 'COMPLETED'
                            WHEN stats.succeeded > 0 THEN 'PARTIALLY_COMPLETED'
                            ELSE 'FAILED'
                        END
                    ELSE 'PROCESSING'
                END,
                completed_at = CASE
                    WHEN (stats.succeeded + stats.failed) >= bj.total_records THEN COALESCE(bj.completed_at, :now)
                    ELSE NULL
                END,
                updated_at = :now
            FROM (
                SELECT
                    COALESCE(SUM(CASE WHEN status = 'SUCCEEDED' THEN 1 ELSE 0 END), 0)::INTEGER AS succeeded,
                    COALESCE(SUM(CASE WHEN status = 'FAILED' THEN 1 ELSE 0 END), 0)::INTEGER AS failed
                FROM bulk_job_items
                WHERE job_id = :jobId
            ) stats
            WHERE bj.job_id = :jobId
              AND bj.status IN ('ACCEPTED', 'PROCESSING')
            """)
    Mono<Long> refreshProgressAtomically(String jobId, ZonedDateTime now);
}
