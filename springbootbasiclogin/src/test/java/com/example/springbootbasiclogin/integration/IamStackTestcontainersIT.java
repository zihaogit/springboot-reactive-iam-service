package com.example.springbootbasiclogin.integration;

import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Real PostgreSQL 17 Testcontainers integration test verifying all Flyway migrations
 * (including V20261101.01 indexes, optimistic locking columns, outbox_events FOR UPDATE SKIP LOCKED,
 * bulk_job_items, security_audit_logs, ciam_sync_state, and atomic ON CONFLICT DO NOTHING webhook claims).
 *
 * <p>Automatically runs whenever Docker is available (e.g., local Docker Desktop or GitHub Actions CI)
 * and skips cleanly when Docker is offline via {@code disabledWithoutDocker = true}.</p>
 */
@Testcontainers(disabledWithoutDocker = true)
class IamStackTestcontainersIT {

    @Container
    static PostgreSQLContainer postgres = new PostgreSQLContainer("postgres:17.12-alpine")
            .withDatabaseName("iam_integration_test")
            .withUsername("postgres")
            .withPassword("testpass");

    @Test
    void allFlywayMigrationsAndAtomicSqlPatternsSucceedOnRealPostgres17() throws Exception {
        Flyway flyway = Flyway.configure()
                .dataSource(postgres.getJdbcUrl(), postgres.getUsername(), postgres.getPassword())
                .locations("classpath:db/migration/common")
                .load();

        var result = flyway.migrate();
        assertThat(result.migrationsExecuted).isGreaterThanOrEqualTo(3);

        try (Connection conn = DriverManager.getConnection(
                postgres.getJdbcUrl(), postgres.getUsername(), postgres.getPassword())) {

            // 1. Verify atomic ON CONFLICT DO NOTHING webhook idempotency claim
            try (PreparedStatement ps = conn.prepareStatement(
                    "INSERT INTO processed_webhook_events (event_id, event_type) VALUES (?, ?) ON CONFLICT (event_id) DO NOTHING")) {
                ps.setString(1, "evt-tc-1");
                ps.setString(2, "user.update");
                assertThat(ps.executeUpdate()).isEqualTo(1);
                assertThat(ps.executeUpdate()).isEqualTo(0); // duplicate claim returns 0!
            }

            // 2. Verify Transactional Outbox table + FOR UPDATE SKIP LOCKED query
            try (PreparedStatement ins = conn.prepareStatement(
                    "INSERT INTO outbox_events (id, aggregate_type, aggregate_id, event_type, topic, partition_key, payload) " +
                            "VALUES ('ob-1', 'BULK_JOB', 'job-1', 'CHUNK', 'bulk-jobs', 'job-1:0', '{}')")) {
                assertThat(ins.executeUpdate()).isEqualTo(1);
            }
            try (PreparedStatement lock = conn.prepareStatement(
                    "SELECT id FROM outbox_events WHERE status = 'PENDING' ORDER BY created_at ASC LIMIT 10 FOR UPDATE SKIP LOCKED");
                 ResultSet rs = lock.executeQuery()) {
                assertThat(rs.next()).isTrue();
                assertThat(rs.getString("id")).isEqualTo("ob-1");
            }

            // 3. Verify durable CIAM watermark upsert
            try (PreparedStatement upsert = conn.prepareStatement(
                    "INSERT INTO ciam_sync_state (sync_key, watermark_millis, last_reconciled_count) VALUES ('fusionauth-users', 1000, 5) " +
                            "ON CONFLICT (sync_key) DO UPDATE SET watermark_millis = GREATEST(ciam_sync_state.watermark_millis, EXCLUDED.watermark_millis)")) {
                assertThat(upsert.executeUpdate()).isEqualTo(1);
            }
        }
    }
}
