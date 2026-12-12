package com.example.springbootbasiclogin.service.audit;

import com.example.springbootbasiclogin.entity.SecurityAuditLog;
import com.example.springbootbasiclogin.repo.SecurityAuditLogRepository;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.micrometer.tracing.Span;
import io.micrometer.tracing.Tracer;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.util.Map;
import java.util.UUID;

/**
 * Append-only security audit logging service for IAM compliance (logins, logouts,
 * password resets/changes, refresh reuse detection, role changes, user deletions, bulk submissions).
 */
@Service
@Slf4j
public class SecurityAuditService {

    private final SecurityAuditLogRepository auditLogRepository;
    private final ObjectMapper objectMapper;
    private final ZoneId zoneId;
    private final ObjectProvider<Tracer> tracerProvider;

    public SecurityAuditService(
            SecurityAuditLogRepository auditLogRepository,
            ObjectMapper objectMapper,
            ZoneId zoneId,
            ObjectProvider<Tracer> tracerProvider) {
        this.auditLogRepository = auditLogRepository;
        this.objectMapper = objectMapper;
        this.zoneId = zoneId;
        this.tracerProvider = tracerProvider;
    }

    public Mono<Void> record(
            String eventType,
            String actorId,
            String actorUsername,
            String targetId,
            String outcome,
            String ipAddress,
            Map<String, Object> details) {

        String traceId = resolveTraceId();
        String detailsJson = serializeDetails(details);

        SecurityAuditLog entry = SecurityAuditLog.builder()
                .eventId(UUID.randomUUID().toString())
                .eventType(eventType)
                .actorId(actorId)
                .actorUsername(actorUsername)
                .targetId(targetId)
                .outcome(outcome)
                .ipAddress(ipAddress)
                .traceId(traceId)
                .detailsJson(detailsJson)
                .createdAt(ZonedDateTime.now(zoneId))
                .build();

        return auditLogRepository.save(entry)
                .doOnError(e -> log.warn("Failed to persist security audit log [{}]: {}", eventType, e.getMessage()))
                .onErrorResume(e -> Mono.empty())
                .then();
    }

    public Mono<Void> record(String eventType, String actorId, String actorUsername, String outcome, Map<String, Object> details) {
        return record(eventType, actorId, actorUsername, actorId, outcome, null, details);
    }

    private String resolveTraceId() {
        Tracer tracer = tracerProvider.getIfAvailable();
        if (tracer != null) {
            Span span = tracer.currentSpan();
            if (span != null && span.context() != null) {
                return span.context().traceId();
            }
        }
        return null;
    }

    private String serializeDetails(Map<String, Object> details) {
        if (details == null || details.isEmpty()) {
            return null;
        }
        try {
            return objectMapper.writeValueAsString(details);
        } catch (JsonProcessingException e) {
            return null;
        }
    }
}
