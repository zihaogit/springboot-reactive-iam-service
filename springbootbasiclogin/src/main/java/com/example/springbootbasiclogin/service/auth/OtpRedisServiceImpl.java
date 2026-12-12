package com.example.springbootbasiclogin.service.auth;

import com.example.springbootbasiclogin.util.SanitizeUtil;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.ReactiveRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.Locale;

/**
 * Reactive Redis OTP and password-reset token store with atomic Lua verification,
 * brute-force attempt caps, and SHA-256 hashing of reset tokens at rest.
 */
@Service
@Slf4j
@RequiredArgsConstructor
public class OtpRedisServiceImpl implements OtpRedisService {

    private static final String OTP_EMAIL_PREFIX = "otp:verify:email:";
    private static final String OTP_ATTEMPTS_PREFIX = "otp:verify:attempts:";
    private static final String TOKEN_RESET_HASH_PREFIX = "token:reset:sha256:";
    private static final int MAX_OTP_VERIFY_ATTEMPTS = 5;

    /**
     * Atomically verifies an email-scoped OTP ("<otp>:<userId>") with a max-attempt cap.
     * - Returns the userId string and deletes both OTP and attempts keys on match.
     * - Increments attempts on mismatch and evicts the OTP once MAX_OTP_VERIFY_ATTEMPTS is reached.
     */
    private static final DefaultRedisScript<String> ATOMIC_VERIFY_OTP_SCRIPT = new DefaultRedisScript<>(
            """
            local saved = redis.call('GET', KEYS[1])
            if not saved then
                return nil
            end
            local sep = string.find(saved, ':', 1, true)
            if not sep then
                redis.call('DEL', KEYS[1], KEYS[2])
                return nil
            end
            local savedOtp = string.sub(saved, 1, sep - 1)
            local userId = string.sub(saved, sep + 1)
            if savedOtp == ARGV[1] then
                redis.call('DEL', KEYS[1], KEYS[2])
                return userId
            end
            local attempts = redis.call('INCR', KEYS[2])
            local ttl = redis.call('PTTL', KEYS[1])
            if ttl > 0 then
                redis.call('PEXPIRE', KEYS[2], ttl)
            end
            if attempts >= tonumber(ARGV[2]) then
                redis.call('DEL', KEYS[1], KEYS[2])
            end
            return nil
            """,
            String.class
    );

    private final ReactiveRedisTemplate<String, String> redisTemplate;

    @Override
    public Mono<Boolean> saveVerificationOtp(int otp, int userId, Duration ttl) {
        log.warn("Unscoped OTP save called without email for userId={}; rejecting global OTP key to prevent collisions", userId);
        return Mono.just(false);
    }

    @Override
    public Mono<Boolean> saveVerificationOtp(String email, int otp, int userId, Duration ttl) {
        if (email == null || email.isBlank()) {
            return saveVerificationOtp(otp, userId, ttl);
        }
        String normalizedEmail = email.toLowerCase(Locale.ROOT).trim();
        String emailKey = OTP_EMAIL_PREFIX + normalizedEmail;
        String attemptsKey = OTP_ATTEMPTS_PREFIX + normalizedEmail;
        String emailVal = otp + ":" + userId;
        log.debug("Saving scoped verification OTP for email={} userId={} ttl={}s",
                SanitizeUtil.forLog(email), userId, ttl.toSeconds());
        return redisTemplate.delete(attemptsKey)
                .then(redisTemplate.opsForValue().set(emailKey, emailVal, ttl));
    }

    @Override
    public Mono<Integer> getAndEvictVerificationOtp(int otp) {
        log.warn("Rejected email-less OTP verification attempt; email parameter is required for scoped OTP security");
        return Mono.empty();
    }

    @Override
    public Mono<Integer> getAndEvictVerificationOtp(String email, int otp) {
        if (email == null || email.isBlank()) {
            return getAndEvictVerificationOtp(otp);
        }
        String normalizedEmail = email.toLowerCase(Locale.ROOT).trim();
        String emailKey = OTP_EMAIL_PREFIX + normalizedEmail;
        String attemptsKey = OTP_ATTEMPTS_PREFIX + normalizedEmail;

        return redisTemplate.execute(
                        ATOMIC_VERIFY_OTP_SCRIPT,
                        List.of(emailKey, attemptsKey),
                        List.of(String.valueOf(otp), String.valueOf(MAX_OTP_VERIFY_ATTEMPTS)))
                .next()
                .flatMap(this::safeParseInteger)
                .doOnNext(userId -> log.debug("Atomically verified & evicted OTP for userId={}", userId));
    }

    @Override
    public Mono<Boolean> savePasswordResetToken(String token, int userId, Duration ttl) {
        String key = TOKEN_RESET_HASH_PREFIX + sha256(token);
        String value = String.valueOf(userId);
        log.debug("Saving hashed password reset token for userId={} ttl={}s", userId, ttl.toSeconds());
        return redisTemplate.opsForValue().set(key, value, ttl);
    }

    @Override
    public Mono<Integer> getAndEvictPasswordResetToken(String token) {
        if (token == null || token.isBlank()) {
            return Mono.empty();
        }
        String key = TOKEN_RESET_HASH_PREFIX + sha256(token);
        return redisTemplate.opsForValue().getAndDelete(key)
                .flatMap(this::safeParseInteger)
                .doOnNext(userId -> log.debug("Evicted password reset token for userId={}", userId));
    }

    public static String sha256(String raw) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(raw.getBytes(StandardCharsets.UTF_8));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 algorithm not available", e);
        }
    }

    private Mono<Integer> safeParseInteger(String value) {
        if (value == null || value.isBlank()) {
            return Mono.empty();
        }
        try {
            return Mono.just(Integer.parseInt(value));
        } catch (NumberFormatException e) {
            log.error("Failed to parse integer from Redis value: {}", e.getMessage());
            return Mono.empty();
        }
    }
}
