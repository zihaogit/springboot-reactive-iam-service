package com.example.springbootbasiclogin.service.auth;

import com.example.springbootbasiclogin.util.SanitizeUtil;
import io.micrometer.core.instrument.MeterRegistry;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.data.redis.core.ReactiveRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

import java.time.Duration;
import java.util.List;
import java.util.Locale;

/**
 * Distributed reactive rate limiter backed by atomic Redis Lua scripts.
 * Eliminates non-atomic INCR+EXPIRE TTL leaks and blocking in-memory locks.
 */
@Service
@Slf4j
public class LoginRateLimiterService {

    private static final String LOGIN_FAIL_USER_PREFIX = "rate:login:failed:user:";
    private static final String LOGIN_FAIL_IP_PREFIX = "rate:login:failed:ip:";
    private static final String ENDPOINT_RATE_PREFIX = "rate:endpoint:";

    private static final int MAX_FAILED_ATTEMPTS_USER = 5;
    private static final int MAX_FAILED_ATTEMPTS_IP = 25;
    private static final Duration LOCK_WINDOW = Duration.ofMinutes(5);

    /**
     * Atomic INCR + PEXPIRE Lua script. Also self-heals keys that somehow lack a TTL (PTTL < 0).
     */
    private static final DefaultRedisScript<Long> ATOMIC_INCR_WITH_TTL_SCRIPT = new DefaultRedisScript<>(
            """
            local current = redis.call('INCR', KEYS[1])
            if current == 1 then
                redis.call('PEXPIRE', KEYS[1], ARGV[1])
            elseif redis.call('PTTL', KEYS[1]) < 0 then
                redis.call('PEXPIRE', KEYS[1], ARGV[1])
            end
            return current
            """,
            Long.class
    );

    private final ReactiveRedisTemplate<String, String> redisTemplate;
    private final ObjectProvider<MeterRegistry> meterRegistryProvider;

    public LoginRateLimiterService(
            ReactiveRedisTemplate<String, String> redisTemplate,
            ObjectProvider<MeterRegistry> meterRegistryProvider) {
        this.redisTemplate = redisTemplate;
        this.meterRegistryProvider = meterRegistryProvider;
    }

    public Mono<Boolean> isLocked(String username) {
        return isLocked(username, null);
    }

    public Mono<Boolean> isLocked(String username, String clientIp) {
        String userKey = hasText(username) ? buildUserKey(username) : null;
        String ipKey = hasText(clientIp) ? buildIpKey(clientIp) : null;

        if (userKey == null && ipKey == null) {
            return Mono.just(false);
        }

        List<String> keys = (userKey != null && ipKey != null)
                ? List.of(userKey, ipKey)
                : List.of(userKey != null ? userKey : ipKey);

        return redisTemplate.opsForValue().multiGet(keys)
                .map(values -> {
                    if (values == null || values.isEmpty()) {
                        return false;
                    }
                    int idx = 0;
                    boolean userLocked = false;
                    boolean ipLocked = false;
                    if (userKey != null && idx < values.size()) {
                        userLocked = parseAttempts(values.get(idx++)) >= MAX_FAILED_ATTEMPTS_USER;
                    }
                    if (ipKey != null && idx < values.size()) {
                        ipLocked = parseAttempts(values.get(idx)) >= MAX_FAILED_ATTEMPTS_IP;
                    }
                    boolean locked = userLocked || ipLocked;
                    if (locked) {
                        recordRateLimitMetric("login", userLocked ? "user" : "ip");
                        log.warn("Login attempt rejected (rate-limited: user={}, ip={}) for '{}' from {}",
                                userLocked, ipLocked, SanitizeUtil.forLog(username), SanitizeUtil.forLog(clientIp));
                    }
                    return locked;
                })
                .defaultIfEmpty(false);
    }

    public Mono<Void> recordFailedAttempt(String username) {
        return recordFailedAttempt(username, null);
    }

    public Mono<Void> recordFailedAttempt(String username, String clientIp) {
        Mono<Void> userIncr = hasText(username)
                ? incrementAtomically(buildUserKey(username), LOCK_WINDOW).then()
                : Mono.empty();
        Mono<Void> ipIncr = hasText(clientIp)
                ? incrementAtomically(buildIpKey(clientIp), LOCK_WINDOW).then()
                : Mono.empty();
        return Mono.when(userIncr, ipIncr);
    }

    public Mono<Void> resetAttempts(String username) {
        if (!hasText(username)) {
            return Mono.empty();
        }
        String key = buildUserKey(username);
        return redisTemplate.delete(key)
                .doOnSuccess(deleted -> log.debug("Reset failed login attempts for '{}' (deleted: {})",
                        SanitizeUtil.forLog(username), deleted))
                .then();
    }

    /**
     * Generic distributed fixed/sliding-window rate limiter using atomic Redis Lua INCR+PEXPIRE.
     * Used for webhooks, OTP verification, forgot-password, and public registration throttling.
     *
     * @return Mono emitting true if within allowed limit, false if rate limit exceeded.
     */
    public Mono<Boolean> isAllowed(String scope, String subject, int maxAttempts, Duration window) {
        String key = ENDPOINT_RATE_PREFIX + scope + ":" + normalize(subject);
        return incrementAtomically(key, window)
                .map(count -> {
                    boolean allowed = count <= maxAttempts;
                    if (!allowed) {
                        recordRateLimitMetric(scope, "window");
                        log.warn("Distributed rate limit exceeded for scope='{}' key='{}' ({}/{})",
                                SanitizeUtil.forLog(scope), SanitizeUtil.forLog(subject), count, maxAttempts);
                    }
                    return allowed;
                })
                .defaultIfEmpty(true);
    }

    private Mono<Long> incrementAtomically(String key, Duration ttl) {
        String ttlMillis = String.valueOf(Math.max(ttl.toMillis(), 1000L));
        return redisTemplate.execute(ATOMIC_INCR_WITH_TTL_SCRIPT, List.of(key), List.of(ttlMillis))
                .next()
                .defaultIfEmpty(1L);
    }

    private void recordRateLimitMetric(String scope, String dimension) {
        MeterRegistry registry = meterRegistryProvider.getIfAvailable();
        if (registry != null) {
            registry.counter("auth_rate_limit_triggered_total",
                    "scope", scope,
                    "dimension", dimension).increment();
        }
    }

    private static int parseAttempts(String raw) {
        if (raw == null || raw.isBlank()) {
            return 0;
        }
        try {
            return Integer.parseInt(raw);
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    private static String buildUserKey(String username) {
        return LOGIN_FAIL_USER_PREFIX + normalize(username);
    }

    private static String buildIpKey(String ip) {
        return LOGIN_FAIL_IP_PREFIX + normalize(ip);
    }

    private static String normalize(String value) {
        return value == null ? "global" : value.toLowerCase(Locale.ROOT).trim();
    }

    private static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }
}
