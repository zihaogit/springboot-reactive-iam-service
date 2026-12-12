-- V20261101.01__Architecture_Hardening_Schema.sql
-- Hardening migration: missing indexes, optimistic locking, transactional outbox,
-- chunked bulk job items, immutable security audit log, and durable CIAM sync watermark.

-- 1. Missing indexes & constraints on existing tables
CREATE INDEX IF NOT EXISTS idx_roles_user_id ON roles(user_id);

DELETE FROM roles a
USING roles b
WHERE a.role_id > b.role_id
  AND a.user_id = b.user_id
  AND a.role = b.role;

CREATE UNIQUE INDEX IF NOT EXISTS uq_roles_user_id_role ON roles(user_id, role);

CREATE INDEX IF NOT EXISTS idx_processed_webhook_events_processed_at
    ON processed_webhook_events(processed_at);

CREATE INDEX IF NOT EXISTS idx_users_unverified_created_at
    ON users(created_at)
    WHERE verified = FALSE;

CREATE UNIQUE INDEX IF NOT EXISTS uq_users_username_lower
    ON users(LOWER(username))
    WHERE username IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS uq_users_email_lower
    ON users(LOWER(email))
    WHERE email IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_bulk_jobs_status_submitted_at
    ON bulk_jobs(status, submitted_at);

DROP INDEX IF EXISTS idx_bulk_jobs_idempotency_key;

-- 2. Optimistic locking & monotonic ordering guard columns
ALTER TABLE users ADD COLUMN IF NOT EXISTS version BIGINT NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN IF NOT EXISTS last_ciam_update_instant BIGINT;

ALTER TABLE bulk_jobs ADD COLUMN IF NOT EXISTS version BIGINT NOT NULL DEFAULT 0;
ALTER TABLE bulk_jobs ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP;

-- 3. Transactional Outbox table (reliable dual-write elimination for Kafka events)
CREATE TABLE IF NOT EXISTS outbox_events (
    id VARCHAR(64) PRIMARY KEY,
    aggregate_type VARCHAR(64) NOT NULL,
    aggregate_id VARCHAR(128) NOT NULL,
    event_type VARCHAR(64) NOT NULL,
    topic VARCHAR(128) NOT NULL,
    partition_key VARCHAR(255) NOT NULL,
    payload TEXT NOT NULL,
    status VARCHAR(24) NOT NULL DEFAULT 'PENDING',
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    published_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_outbox_events_pending
    ON outbox_events(status, next_attempt_at)
    WHERE status IN ('PENDING', 'FAILED');

CREATE INDEX IF NOT EXISTS idx_outbox_events_published_at
    ON outbox_events(published_at)
    WHERE status = 'PUBLISHED';

-- 4. Chunked / item-level bulk job tracking table
CREATE TABLE IF NOT EXISTS bulk_job_items (
    id BIGSERIAL PRIMARY KEY,
    job_id VARCHAR(64) NOT NULL REFERENCES bulk_jobs(job_id) ON DELETE CASCADE,
    record_index INTEGER NOT NULL,
    client_ref_id VARCHAR(255),
    username VARCHAR(255) NOT NULL,
    email VARCHAR(255) NOT NULL,
    status VARCHAR(24) NOT NULL DEFAULT 'PENDING',
    attempts INTEGER NOT NULL DEFAULT 0,
    error_field VARCHAR(255),
    error_message TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(job_id, record_index)
);

CREATE INDEX IF NOT EXISTS idx_bulk_job_items_job_status
    ON bulk_job_items(job_id, status);

-- 5. Immutable Security Audit Log table (IAM compliance)
CREATE TABLE IF NOT EXISTS security_audit_logs (
    id BIGSERIAL PRIMARY KEY,
    event_id VARCHAR(64) NOT NULL UNIQUE,
    event_type VARCHAR(64) NOT NULL,
    actor_id VARCHAR(128),
    actor_username VARCHAR(255),
    target_id VARCHAR(128),
    outcome VARCHAR(32) NOT NULL,
    ip_address VARCHAR(64),
    trace_id VARCHAR(64),
    details_json TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_security_audit_logs_created_at
    ON security_audit_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_security_audit_logs_actor
    ON security_audit_logs(actor_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_security_audit_logs_event_type
    ON security_audit_logs(event_type, created_at DESC);

-- 6. Durable CIAM Reconciliation Watermark table (replaces volatile Redis watermark)
CREATE TABLE IF NOT EXISTS ciam_sync_state (
    sync_key VARCHAR(64) PRIMARY KEY,
    watermark_millis BIGINT NOT NULL,
    last_run_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_reconciled_count INTEGER NOT NULL DEFAULT 0
);

-- 7. Grants for least-privilege runtime role (app_user)
DO
$do$
BEGIN
   IF EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'app_user') THEN
      GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE outbox_events TO app_user;
      GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE bulk_job_items TO app_user;
      GRANT USAGE, SELECT ON SEQUENCE bulk_job_items_id_seq TO app_user;
      GRANT SELECT, INSERT ON TABLE security_audit_logs TO app_user;
      GRANT USAGE, SELECT ON SEQUENCE security_audit_logs_id_seq TO app_user;
      GRANT SELECT, INSERT, UPDATE ON TABLE ciam_sync_state TO app_user;
   END IF;
END
$do$;
