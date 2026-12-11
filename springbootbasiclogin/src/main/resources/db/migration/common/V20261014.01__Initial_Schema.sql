-- V20261014.01__Initial_Schema.sql
-- Consolidated Initial Schema & Least-Privilege Application Role

-- 1. Create restricted application user role if it does not already exist
-- Password and LOGIN capability must be provisioned via environment/secret management (not hardcoded in VCS)
DO
$do$
BEGIN
   IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'app_user') THEN
      CREATE ROLE app_user NOLOGIN;
   END IF;
END
$do$;

-- 2. Core Users table (thin identity anchor + local query fields; FusionAuth is source of truth for credentials & full profile)
CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    fusionauth_user_id VARCHAR(64),
    username VARCHAR(255) UNIQUE,
    email VARCHAR(255) UNIQUE,
    active BOOLEAN DEFAULT TRUE,
    verified BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_users_fusionauth_user_id ON users(fusionauth_user_id);

-- 3. Roles table
CREATE TABLE IF NOT EXISTS roles (
    role_id SERIAL PRIMARY KEY,
    user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
    role VARCHAR(255) NOT NULL
);

-- 4. Processed Webhook Events table (Idempotency)
CREATE TABLE IF NOT EXISTS processed_webhook_events (
    event_id VARCHAR(64) PRIMARY KEY,
    event_type VARCHAR(64) NOT NULL,
    processed_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
);

-- 5. Permissions & Grants for application runtime user (app_user)
DO
$do$
DECLARE
    curr_db TEXT;
BEGIN
    SELECT current_database() INTO curr_db;
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO app_user', curr_db);
END
$do$;

GRANT USAGE ON SCHEMA public TO app_user;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO app_user;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO app_user;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO app_user;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO app_user;
