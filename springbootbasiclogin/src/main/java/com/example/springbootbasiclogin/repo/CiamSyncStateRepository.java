package com.example.springbootbasiclogin.repo;

import com.example.springbootbasiclogin.entity.CiamSyncState;
import org.springframework.data.r2dbc.repository.Modifying;
import org.springframework.data.r2dbc.repository.Query;
import org.springframework.data.repository.reactive.ReactiveCrudRepository;
import org.springframework.stereotype.Repository;
import reactor.core.publisher.Mono;

import java.time.ZonedDateTime;

@Repository
public interface CiamSyncStateRepository extends ReactiveCrudRepository<CiamSyncState, String> {

    @Modifying
    @Query("""
            INSERT INTO ciam_sync_state (sync_key, watermark_millis, last_run_at, last_reconciled_count)
            VALUES (:syncKey, :watermarkMillis, :lastRunAt, :lastReconciledCount)
            ON CONFLICT (sync_key) DO UPDATE
            SET watermark_millis = GREATEST(ciam_sync_state.watermark_millis, EXCLUDED.watermark_millis),
                last_run_at = EXCLUDED.last_run_at,
                last_reconciled_count = EXCLUDED.last_reconciled_count
            """)
    Mono<Long> upsertWatermark(String syncKey, long watermarkMillis, ZonedDateTime lastRunAt, int lastReconciledCount);
}
