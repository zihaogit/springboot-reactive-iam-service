package com.example.springbootbasiclogin.entity;

import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import org.springframework.data.annotation.Id;
import org.springframework.data.annotation.PersistenceCreator;
import org.springframework.data.annotation.Transient;
import org.springframework.data.domain.Persistable;
import org.springframework.data.relational.core.mapping.Column;
import org.springframework.data.relational.core.mapping.Table;

import java.time.ZonedDateTime;

@NoArgsConstructor
@Getter
@Setter
@Table("ciam_sync_state")
public class CiamSyncState implements Persistable<String> {

    @Id
    @Column("sync_key")
    private String syncKey;

    @Column("watermark_millis")
    private long watermarkMillis;

    @Column("last_run_at")
    private ZonedDateTime lastRunAt;

    @Column("last_reconciled_count")
    private int lastReconciledCount;

    @Transient
    private boolean newRecord = true;

    @PersistenceCreator
    public CiamSyncState(String syncKey, long watermarkMillis, ZonedDateTime lastRunAt, int lastReconciledCount) {
        this.syncKey = syncKey;
        this.watermarkMillis = watermarkMillis;
        this.lastRunAt = lastRunAt;
        this.lastReconciledCount = lastReconciledCount;
        this.newRecord = false;
    }

    @Override
    public String getId() {
        return syncKey;
    }

    @Override
    public boolean isNew() {
        return newRecord;
    }
}
