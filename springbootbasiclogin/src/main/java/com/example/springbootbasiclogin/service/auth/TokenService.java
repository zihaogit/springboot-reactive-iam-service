package com.example.springbootbasiclogin.service.auth;

import com.example.springbootbasiclogin.config.ApplicationPropertiesConfig;
import com.example.springbootbasiclogin.constant.AuthResponseCode;
import com.example.springbootbasiclogin.dto.auth.RefreshTokenRequest;
import com.example.springbootbasiclogin.dto.auth.TokenResponse;
import com.example.springbootbasiclogin.entity.Roles;
import com.example.springbootbasiclogin.entity.Users;
import com.example.springbootbasiclogin.exception.CustomException;
import com.example.springbootbasiclogin.repo.RoleRepository;
import com.example.springbootbasiclogin.repo.UserRepository;
import com.example.springbootbasiclogin.service.audit.SecurityAuditService;
import com.example.springbootbasiclogin.service.jwt.JwtService;
import com.example.springbootbasiclogin.util.SanitizeUtil;
import com.nimbusds.jwt.JWTClaimsSet;
import io.micrometer.core.instrument.MeterRegistry;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.data.redis.core.ReactiveRedisTemplate;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Manages JWT issuance, single-RTT Redis + L1 Caffeine/PubSub revocation checks,
 * and atomic refresh-token rotation with family reuse detection (RFC 9700).
 */
@Service
@Slf4j
public class TokenService {

    private static final String REVOKED_TOKEN_PREFIX = "token:revoked:hash:";
    private static final String REVOKED_USER_PREFIX = "token:revoked:user:";
    private static final String REFRESH_USED_PREFIX = "token:refresh:used:";
    private static final String REVOKED_FAMILY_PREFIX = "token:family:revoked:";

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final JwtService jwtService;
    private final ApplicationPropertiesConfig applicationProperties;
    private final ReactiveRedisTemplate<String, String> redisTemplate;
    private final TokenRevocationCache revocationCache;
    private final SecurityAuditService securityAuditService;
    private final ObjectProvider<MeterRegistry> meterRegistryProvider;

    public TokenService(
            UserRepository userRepository,
            RoleRepository roleRepository,
            JwtService jwtService,
            ApplicationPropertiesConfig applicationProperties,
            ReactiveRedisTemplate<String, String> redisTemplate,
            TokenRevocationCache revocationCache,
            SecurityAuditService securityAuditService,
            ObjectProvider<MeterRegistry> meterRegistryProvider) {
        this.userRepository = userRepository;
        this.roleRepository = roleRepository;
        this.jwtService = jwtService;
        this.applicationProperties = applicationProperties;
        this.redisTemplate = redisTemplate;
        this.revocationCache = revocationCache;
        this.securityAuditService = securityAuditService;
        this.meterRegistryProvider = meterRegistryProvider;
    }

    public TokenResponse buildTokenResponse(Users user, List<String> roles) {
        return buildTokenResponse(user, roles, UUID.randomUUID().toString());
    }

    public TokenResponse buildTokenResponse(Users user, List<String> roles, String familyId) {
        String accessToken = jwtService.generateAccessToken(user, roles);
        String refreshToken = jwtService.generateRefreshToken(user, familyId);
        long expiresIn = applicationProperties.getAuth().getJwt().getAccessTokenTtl().toSeconds();

        return TokenResponse.builder()
                .accessToken(accessToken)
                .refreshToken(refreshToken)
                .tokenType("Bearer")
                .expiresIn(expiresIn)
                .username(user.getUsername())
                .build();
    }

    public Mono<TokenResponse> generateTokensForUser(String subjectOrUsername) {
        return generateTokensForUser(subjectOrUsername, UUID.randomUUID().toString());
    }

    public Mono<TokenResponse> generateTokensForUser(String subjectOrUsername, String familyId) {
        return userRepository.findByFusionAuthUserId(subjectOrUsername)
                .switchIfEmpty(Mono.defer(() -> userRepository.findByUsername(subjectOrUsername)))
                .switchIfEmpty(Mono.error(new CustomException(AuthResponseCode.AUTH_000110_USER_NOT_REGISTERED)))
                .flatMap(user -> {
                    if (!user.isVerified()) {
                        return Mono.error(new CustomException(AuthResponseCode.AUTH_000202_INVALID_VERIFICATION_LINK));
                    }
                    if (!user.isActive()) {
                        return Mono.error(new CustomException(AuthResponseCode.AUTH_000401_UNAUTHORIZED));
                    }
                    return roleRepository.findByUserId(user.getId())
                            .map(Roles::getRole)
                            .collectList()
                            .map(roles -> buildTokenResponse(user, roles, familyId));
                });
    }

    /**
     * Atomically rotates a refresh token using Redis SETNX with refresh-token family reuse detection.
     * If a previously rotated refresh token is replayed, the entire session family and all user tokens are revoked.
     */
    public Mono<TokenResponse> refreshToken(RefreshTokenRequest request) {
        return Mono.fromCallable(() -> jwtService.parseAndValidateToken(request.getRefreshToken()))
                .onErrorMap(e -> new CustomException(AuthResponseCode.AUTH_000115_INVALID_REFRESH_TOKEN, e))
                .flatMap(claims -> handleValidatedRefreshClaims(request.getRefreshToken(), claims));
    }

    private Mono<TokenResponse> handleValidatedRefreshClaims(String rawRefreshToken, JWTClaimsSet claims) {
        if (!jwtService.isTokenType(claims, "REFRESH")) {
            return Mono.error(new CustomException(AuthResponseCode.AUTH_000115_INVALID_REFRESH_TOKEN));
        }
        String subject = claims.getSubject();
        Instant issuedAt = JwtService.extractIssuedAt(claims);
        String tokenIdentifier = resolveTokenIdentifier(claims, rawRefreshToken);
        String familyId = JwtService.extractFamilyId(claims);
        String effectiveFamilyId = (familyId != null && !familyId.isBlank()) ? familyId : UUID.randomUUID().toString();
        Duration refreshTtl = applicationProperties.getAuth().getJwt().getRefreshTokenTtl();

        return isRefreshFamilyRevoked(familyId)
                .flatMap(familyRevoked -> {
                    if (Boolean.TRUE.equals(familyRevoked)) {
                        log.warn("Rejected refresh token belonging to revoked family '{}' for subject '{}'",
                                SanitizeUtil.forLog(familyId), SanitizeUtil.forLog(subject));
                        return Mono.error(new CustomException(AuthResponseCode.AUTH_000115_INVALID_REFRESH_TOKEN));
                    }
                    return isTokenRevoked(rawRefreshToken, subject, issuedAt, tokenIdentifier)
                            .flatMap(revoked -> {
                                if (Boolean.TRUE.equals(revoked)) {
                                    log.warn("Attempt to use revoked refresh token for subject '{}'",
                                            SanitizeUtil.forLog(subject));
                                    return Mono.error(new CustomException(AuthResponseCode.AUTH_000115_INVALID_REFRESH_TOKEN));
                                }

                                // Atomic single-use rotation claim via SETNX (prevents concurrent replay races)
                                String usedKey = REFRESH_USED_PREFIX + tokenIdentifier;
                                return redisTemplate.opsForValue()
                                        .setIfAbsent(usedKey, effectiveFamilyId, refreshTtl)
                                        .defaultIfEmpty(false)
                                        .flatMap(claimed -> {
                                            if (!Boolean.TRUE.equals(claimed)) {
                                                // Reuse detected! Revoke entire token family + user sessions immediately.
                                                log.error("SECURITY ALERT: Refresh token reuse detected for subject='{}' family='{}' — revoking session family!",
                                                        SanitizeUtil.forLog(subject), SanitizeUtil.forLog(effectiveFamilyId));
                                                incrementMetric("auth_refresh_reuse_detected_total");
                                                return revokeRefreshFamily(effectiveFamilyId, refreshTtl)
                                                        .then(revokeUserTokens(subject))
                                                        .then(securityAuditService.record(
                                                                "REFRESH_TOKEN_REUSE_DETECTED",
                                                                subject,
                                                                JwtService.getStringClaim(claims, JwtService.CLAIM_USERNAME),
                                                                "REVOKED_ALL_SESSIONS",
                                                                Map.of("familyId", effectiveFamilyId, "jti", tokenIdentifier)))
                                                        .then(Mono.error(new CustomException(AuthResponseCode.AUTH_000115_INVALID_REFRESH_TOKEN)));
                                            }
                                            incrementMetric("auth_token_refresh_total");
                                            return generateTokensForUser(subject, effectiveFamilyId);
                                        });
                            });
                });
    }

    public Mono<Void> revokeToken(String token, Duration ttl) {
        return revokeToken(token, hashToken(token), ttl);
    }

    public Mono<Void> revokeToken(String token, String tokenIdentifier, Duration ttl) {
        String id = (tokenIdentifier != null && !tokenIdentifier.isBlank()) ? tokenIdentifier : hashToken(token);
        String tokenKey = REVOKED_TOKEN_PREFIX + id;
        return redisTemplate.opsForValue().set(tokenKey, "1", ttl)
                .then(revocationCache.publishTokenRevoked(id))
                .doOnSuccess(v -> incrementMetric("auth_token_revocations_total"));
    }

    public Mono<Void> revokeUserTokens(Users user) {
        if (user == null) {
            return Mono.empty();
        }
        return revokeUserTokens(JwtService.resolveSubject(user));
    }

    public Mono<Void> revokeUserTokens(String subjectOrUsername) {
        if (subjectOrUsername == null || subjectOrUsername.isBlank()) {
            return Mono.empty();
        }
        String normalized = subjectOrUsername.toLowerCase(Locale.ROOT).trim();
        String userKey = REVOKED_USER_PREFIX + normalized;
        long now = Instant.now().toEpochMilli();
        Duration maxTtl = applicationProperties.getAuth().getJwt().getRefreshTokenTtl();
        return redisTemplate.opsForValue().set(userKey, String.valueOf(now), maxTtl)
                .then(revocationCache.publishUserRevoked(normalized, now))
                .doOnSuccess(v -> incrementMetric("auth_user_revocations_total"));
    }

    public Mono<Boolean> isTokenRevoked(String token, String subject, Instant issuedAt) {
        return isTokenRevoked(token, subject, issuedAt, null);
    }

    /**
     * Checks L1 Caffeine cache first (0 Redis RTT on known revocations), then executes a single
     * Redis MGET(tokenKey, userKey) instead of two sequential round-trips.
     */
    public Mono<Boolean> isTokenRevoked(String token, String subject, Instant issuedAt, String jti) {
        String tokenIdentifier = (jti != null && !jti.isBlank()) ? jti : hashToken(token);
        String normalizedSubject = TokenRevocationCache.normalize(subject);

        // Fast-path L1 Caffeine revocation hit (zero network RTT)
        if (Boolean.TRUE.equals(revocationCache.isTokenExplicitlyRevoked(tokenIdentifier))) {
            return Mono.just(true);
        }
        Long cachedCutoff = revocationCache.getUserCutoffMillis(normalizedSubject);
        if (cachedCutoff != null && issuedAt != null && issuedAt.toEpochMilli() <= cachedCutoff) {
            return Mono.just(true);
        }

        // Single-RTT Redis MGET for both per-token hash/jti and per-user revocation cutoff
        String tokenKey = REVOKED_TOKEN_PREFIX + tokenIdentifier;
        String userKey = REVOKED_USER_PREFIX + normalizedSubject;

        return redisTemplate.opsForValue().multiGet(List.of(tokenKey, userKey))
                .map(values -> {
                    if (values == null || values.isEmpty()) {
                        return false;
                    }
                    String tokenFlag = values.get(0);
                    if (tokenFlag != null) {
                        revocationCache.cacheRevokedToken(tokenIdentifier);
                        return true;
                    }
                    String cutoffStr = values.size() > 1 ? values.get(1) : null;
                    if (cutoffStr != null) {
                        try {
                            long cutoff = Long.parseLong(cutoffStr);
                            revocationCache.cacheUserCutoff(normalizedSubject, cutoff);
                            return issuedAt != null && issuedAt.toEpochMilli() <= cutoff;
                        } catch (NumberFormatException e) {
                            log.debug("Non-numeric revocation cutoff for subject '{}'", SanitizeUtil.forLog(subject));
                        }
                    }
                    return false;
                })
                .defaultIfEmpty(false);
    }

    private Mono<Boolean> isRefreshFamilyRevoked(String familyId) {
        if (familyId == null || familyId.isBlank()) {
            return Mono.just(false);
        }
        return redisTemplate.hasKey(REVOKED_FAMILY_PREFIX + familyId).defaultIfEmpty(false);
    }

    private Mono<Void> revokeRefreshFamily(String familyId, Duration ttl) {
        if (familyId == null || familyId.isBlank()) {
            return Mono.empty();
        }
        return redisTemplate.opsForValue().set(REVOKED_FAMILY_PREFIX + familyId, "1", ttl).then();
    }

    public String resolveTokenIdentifier(JWTClaimsSet claims, String rawToken) {
        if (claims != null && claims.getJWTID() != null && !claims.getJWTID().isBlank()) {
            return claims.getJWTID();
        }
        return hashToken(rawToken);
    }

    public String hashToken(String token) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] hash = md.digest(token.getBytes(StandardCharsets.UTF_8));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new CustomException(AuthResponseCode.AUTH_000500_SERVER_ERROR, e);
        }
    }

    private void incrementMetric(String name) {
        MeterRegistry registry = meterRegistryProvider.getIfAvailable();
        if (registry != null) {
            registry.counter(name).increment();
        }
    }
}
