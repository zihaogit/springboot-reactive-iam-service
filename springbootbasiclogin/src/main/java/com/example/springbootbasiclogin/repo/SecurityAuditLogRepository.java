package com.example.springbootbasiclogin.repo;

import com.example.springbootbasiclogin.entity.SecurityAuditLog;
import org.springframework.data.r2dbc.repository.Query;
import org.springframework.data.repository.reactive.ReactiveCrudRepository;
import org.springframework.stereotype.Repository;
import reactor.core.publisher.Flux;

@Repository
public interface SecurityAuditLogRepository extends ReactiveCrudRepository<SecurityAuditLog, Long> {

    @Query("SELECT * FROM security_audit_logs ORDER BY created_at DESC LIMIT :limit")
    Flux<SecurityAuditLog> findRecent(int limit);

    @Query("SELECT * FROM security_audit_logs WHERE actor_id = :actorId ORDER BY created_at DESC LIMIT :limit")
    Flux<SecurityAuditLog> findRecentByActorId(String actorId, int limit);
}
