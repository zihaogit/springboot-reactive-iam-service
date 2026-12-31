package com.example.springbootbasiclogin.service.webhook;

import com.example.springbootbasiclogin.config.ApplicationPropertiesConfig;
import com.example.springbootbasiclogin.entity.ProcessedWebhookEvent;
import com.example.springbootbasiclogin.repo.ProcessedWebhookEventRepository;
import com.example.springbootbasiclogin.service.auth.LoginRateLimiterService;
import com.example.springbootbasiclogin.util.SanitizeUtil;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.MACVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.util.Base64;
import java.util.Date;

/**
 * Webhook security controls: constant-time shared secret verification, JWT/HMAC signature verification,
 * replay timestamp checks, distributed Redis Lua rate limiting (non-blocking & multi-pod safe),
 * and atomic PostgreSQL ON CONFLICT DO NOTHING idempotency claiming.
 */
@Service
@Slf4j
public class WebhookSecurityService {

    private static final int MIN_SIGNING_KEY_BYTES = 32;
    private static final long CLOCK_SKEW_TOLERANCE_MILLIS = 60_000L;

    private final ApplicationPropertiesConfig applicationProperties;
    private final ProcessedWebhookEventRepository processedWebhookEventRepository;
    private final LoginRateLimiterService rateLimiterService;
    private final ZoneId zoneId;

    public WebhookSecurityService(ApplicationPropertiesConfig applicationProperties,
                                  ProcessedWebhookEventRepository processedWebhookEventRepository,
                                  LoginRateLimiterService rateLimiterService,
                                  ZoneId zoneId) {
        this.applicationProperties = applicationProperties;
        this.processedWebhookEventRepository = processedWebhookEventRepository;
        this.rateLimiterService = rateLimiterService;
        this.zoneId = zoneId;
    }

    public boolean verifySecret(String headerSecret) {
        String configuredSecret = applicationProperties.getAuth().getWebhook().getSecret();
        if (configuredSecret == null || configuredSecret.isBlank()) {
            log.error("Webhook secret is NOT configured; rejecting incoming webhook request");
            return false;
        }
        if (headerSecret == null || headerSecret.isBlank()) {
            log.warn("Webhook secret header missing but secret is configured");
            return false;
        }
        boolean match = MessageDigest.isEqual(
                configuredSecret.getBytes(StandardCharsets.UTF_8),
                headerSecret.getBytes(StandardCharsets.UTF_8));
        if (!match) {
            log.warn("Webhook secret header does not match configured secret");
        }
        return match;
    }

    public boolean verifySignature(String rawPayload, String signatureHeader, String signatureJwtHeader) {
        String signingKey = applicationProperties.getAuth().getWebhook().getSignatureKey();
        if (signingKey == null || signingKey.isBlank()) {
            log.error("No webhook signature key configured — rejecting webhook request");
            return false;
        }

        if (signatureJwtHeader != null && !signatureJwtHeader.isBlank()) {
            return verifyJwtSignature(rawPayload, signatureJwtHeader);
        }

        if (signatureHeader != null && !signatureHeader.isBlank()) {
            return verifyRawHmac(rawPayload, signatureHeader);
        }

        log.warn("Signature key is configured, but neither X-FusionAuth-Signature-JWT nor X-FusionAuth-Signature header was provided");
        return false;
    }

    public boolean verifyJwtSignature(String rawPayload, String signatureJwt) {
        String signingKey = applicationProperties.getAuth().getWebhook().getSignatureKey();
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(rawPayload.getBytes(StandardCharsets.UTF_8));
            String computedBase64 = Base64.getEncoder().encodeToString(digest);

            byte[] keyBytes = signingKey.getBytes(StandardCharsets.UTF_8);
            if (keyBytes.length < MIN_SIGNING_KEY_BYTES) {
                log.error("Webhook signing key length must be at least {} bytes", MIN_SIGNING_KEY_BYTES);
                return false;
            }
            SignedJWT signedJwt = SignedJWT.parse(signatureJwt);
            JWSAlgorithm alg = signedJwt.getHeader().getAlgorithm();
            if (alg == null || !JWSAlgorithm.Family.HMAC_SHA.contains(alg)) {
                log.warn("X-FusionAuth-Signature-JWT uses unsupported algorithm: {}", SanitizeUtil.forLog(String.valueOf(alg)));
                return false;
            }
            if (!signedJwt.verify(new MACVerifier(keyBytes))) {
                log.warn("X-FusionAuth-Signature-JWT signature verification failed");
                return false;
            }

            JWTClaimsSet claims = signedJwt.getJWTClaimsSet();
            Date now = new Date();
            if (claims.getExpirationTime() != null && !claims.getExpirationTime().after(now)) {
                log.warn("X-FusionAuth-Signature-JWT is expired");
                return false;
            }
            if (claims.getNotBeforeTime() != null && claims.getNotBeforeTime().after(now)) {
                log.warn("X-FusionAuth-Signature-JWT is not yet valid");
                return false;
            }

            String claimHash = claims.getStringClaim("request_body_sha256");
            if (claimHash == null) {
                log.warn("X-FusionAuth-Signature-JWT missing 'request_body_sha256' claim");
                return false;
            }

            boolean match = MessageDigest.isEqual(
                    computedBase64.getBytes(StandardCharsets.UTF_8),
                    claimHash.getBytes(StandardCharsets.UTF_8));
            if (!match) {
                log.warn("request_body_sha256 claim does not match computed payload hash");
            }
            return match;
        } catch (Exception e) {
            log.error("Failed to verify X-FusionAuth-Signature-JWT: {}", e.getMessage());
            return false;
        }
    }

    private boolean verifyRawHmac(String rawPayload, String signatureHeader) {
        String signingKey = applicationProperties.getAuth().getWebhook().getSignatureKey();
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(signingKey.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            byte[] computedHmac = mac.doFinal(rawPayload.getBytes(StandardCharsets.UTF_8));
            byte[] providedHmac = Base64.getDecoder().decode(signatureHeader);

            boolean match = MessageDigest.isEqual(computedHmac, providedHmac);
            if (!match) {
                log.warn("HMAC-SHA256 signature verification failed");
            }
            return match;
        } catch (Exception e) {
            log.error("Error computing HMAC-SHA256 signature", e);
            return false;
        }
    }

    public boolean verifyTimestamp(long createInstantMillis) {
        long maxAgeSeconds = applicationProperties.getAuth().getWebhook().getMaxEventAgeSeconds();
        long nowMillis = Instant.now().toEpochMilli();
        long ageMillis = nowMillis - createInstantMillis;

        if (ageMillis < 0) {
            if (Math.abs(ageMillis) > CLOCK_SKEW_TOLERANCE_MILLIS) {
                log.warn("Webhook event timestamp is too far in the future: {}ms", ageMillis);
                return false;
            }
            return true;
        }

        boolean valid = ageMillis <= (maxAgeSeconds * 1000);
        if (!valid) {
            log.warn("Webhook event is too old: {}ms (max allowed: {}ms)", ageMillis, maxAgeSeconds * 1000);
        }
        return valid;
    }

    /**
     * Distributed, non-blocking Redis Lua rate limiter (safe across multiple Kubernetes replicas).
     */
    public Mono<Boolean> checkRateLimit() {
        ApplicationPropertiesConfig.RateLimitConfig config = applicationProperties.getAuth().getWebhook().getRateLimit();
        int maxAttempts = config.getMaxAttempts();
        Duration window = Duration.ofSeconds(config.getWindowSeconds());
        return rateLimiterService.isAllowed("webhook", "fusionauth", maxAttempts, window)
                .onErrorResume(e -> {
                    log.warn("Redis webhook rate-limit check failed (allowing traffic to avoid dropping webhooks): {}", e.getMessage());
                    return Mono.just(true);
                });
    }

    public Mono<Boolean> isEventAlreadyProcessed(String eventId) {
        return processedWebhookEventRepository.existsByEventId(eventId);
    }

    /**
     * Atomically claims an event ID via INSERT ... ON CONFLICT DO NOTHING.
     *
     * @return Mono emitting true if this caller claimed the event (first time), false if duplicate.
     */
    public Mono<Boolean> claimEventAtomically(String eventId, String eventType) {
        return processedWebhookEventRepository.insertIfAbsent(eventId, eventType, ZonedDateTime.now(zoneId))
                .map(rows -> rows != null && rows > 0)
                .defaultIfEmpty(false);
    }

    public Mono<ProcessedWebhookEvent> recordProcessedEvent(String eventId, String eventType) {
        ProcessedWebhookEvent event = ProcessedWebhookEvent.builder()
                .eventId(eventId)
                .eventType(eventType)
                .processedAt(ZonedDateTime.now(zoneId))
                .isNew(true)
                .build();
        return processedWebhookEventRepository.save(event);
    }
}
