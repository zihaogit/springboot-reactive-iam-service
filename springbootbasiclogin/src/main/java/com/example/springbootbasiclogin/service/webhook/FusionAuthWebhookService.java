package com.example.springbootbasiclogin.service.webhook;

import com.example.springbootbasiclogin.util.SanitizeUtil;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.micrometer.core.instrument.MeterRegistry;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Service;
import org.springframework.transaction.reactive.TransactionalOperator;
import reactor.core.publisher.Mono;

import java.util.Map;

/**
 * Authenticates, rate-limits (distributed Redis Lua), deduplicates atomically via PostgreSQL
 * {@code INSERT ... ON CONFLICT DO NOTHING}, and dispatches verified FusionAuth webhooks inside
 * a single transaction with the Outbox table (zero dual-write race).
 */
@Service
@Slf4j
public class FusionAuthWebhookService {

    private final WebhookSecurityService webhookSecurityService;
    private final WebhookEventDispatcher webhookEventDispatcher;
    private final TransactionalOperator transactionalOperator;
    private final ObjectMapper objectMapper;
    private final ObjectProvider<MeterRegistry> meterRegistryProvider;

    public FusionAuthWebhookService(
            WebhookSecurityService webhookSecurityService,
            WebhookEventDispatcher webhookEventDispatcher,
            TransactionalOperator transactionalOperator,
            ObjectMapper objectMapper,
            ObjectProvider<MeterRegistry> meterRegistryProvider) {
        this.webhookSecurityService = webhookSecurityService;
        this.webhookEventDispatcher = webhookEventDispatcher;
        this.transactionalOperator = transactionalOperator;
        this.objectMapper = objectMapper;
        this.meterRegistryProvider = meterRegistryProvider;
    }

    public Mono<ResponseEntity<Map<String, String>>> handleWebhook(
            String rawPayload,
            String webhookSecret,
            String fusionAuthSig,
            String fusionAuthJwtSig) {

        // 1. Distributed non-blocking Redis Lua rate limiting
        return webhookSecurityService.checkRateLimit()
                .flatMap(allowed -> {
                    if (!Boolean.TRUE.equals(allowed)) {
                        recordWebhookMetric("rate_limited", "unknown");
                        return Mono.just(ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                                .body(Map.of("error", "Rate limit exceeded")));
                    }

                    // 2. Shared Secret Verification
                    if (!webhookSecurityService.verifySecret(webhookSecret)) {
                        recordWebhookMetric("invalid_secret", "unknown");
                        return Mono.just(ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                                .body(Map.of("error", "Invalid webhook secret")));
                    }

                    // 3. Cryptographic Signature Verification (JWT or raw HMAC)
                    if (!webhookSecurityService.verifySignature(rawPayload, fusionAuthSig, fusionAuthJwtSig)) {
                        recordWebhookMetric("invalid_signature", "unknown");
                        return Mono.just(ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                                .body(Map.of("error", "Invalid signature")));
                    }

                    // 4. Parse JSON payload
                    JsonNode root;
                    try {
                        root = objectMapper.readTree(rawPayload);
                    } catch (JsonProcessingException e) {
                        log.error("Failed to parse webhook payload", e);
                        return Mono.just(ResponseEntity.badRequest()
                                .body(Map.of("error", "Invalid JSON payload")));
                    }

                    JsonNode eventNode = root.path("event");
                    if (eventNode.isMissingNode()) {
                        return Mono.just(ResponseEntity.badRequest()
                                .body(Map.of("error", "Missing 'event' field")));
                    }

                    String eventId = eventNode.path("id").asText(null);
                    String eventType = eventNode.path("type").asText(null);
                    long createInstant = eventNode.path("createInstant").asLong(0);
                    JsonNode userNode = eventNode.path("user");

                    if (eventId == null || eventType == null) {
                        return Mono.just(ResponseEntity.badRequest()
                                .body(Map.of("error", "Missing event 'id' or 'type'")));
                    }

                    // 5. Timestamp Replay Protection
                    if (createInstant > 0 && !webhookSecurityService.verifyTimestamp(createInstant)) {
                        recordWebhookMetric("stale_timestamp", eventType);
                        return Mono.just(ResponseEntity.badRequest()
                                .body(Map.of("error", "Event timestamp outside acceptable window")));
                    }

                    // 6. Atomic Idempotency Claim + Outbox Dispatch in ONE transaction
                    Mono<ResponseEntity<Map<String, String>>> txWork = webhookSecurityService
                            .claimEventAtomically(eventId, eventType)
                            .flatMap(claimed -> {
                                if (!Boolean.TRUE.equals(claimed)) {
                                    recordWebhookMetric("duplicate", eventType);
                                    log.info("Webhook event {} already claimed (idempotent), returning 200",
                                            SanitizeUtil.forLog(eventId));
                                    return Mono.just(ResponseEntity.ok(
                                            Map.of("status", "ok", "message", "Event already processed")));
                                }

                                return webhookEventDispatcher.dispatch(eventId, eventType, userNode)
                                        .doOnSuccess(v -> recordWebhookMetric("accepted", eventType))
                                        .thenReturn(ResponseEntity.ok(Map.of("status", "ok")));
                            });

                    return transactionalOperator.transactional(txWork)
                            .onErrorResume(e -> {
                                recordWebhookMetric("error", eventType);
                                log.error("Error processing webhook event {} ({})",
                                        SanitizeUtil.forLog(eventId), SanitizeUtil.forLog(eventType), e);
                                return Mono.just(ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                                        .body(Map.of("error", "Internal processing error")));
                            });
                });
    }

    private void recordWebhookMetric(String outcome, String eventType) {
        MeterRegistry registry = meterRegistryProvider.getIfAvailable();
        if (registry != null) {
            registry.counter("fusionauth_webhooks_total",
                    "outcome", outcome,
                    "event_type", eventType != null ? eventType : "unknown").increment();
        }
    }
}
