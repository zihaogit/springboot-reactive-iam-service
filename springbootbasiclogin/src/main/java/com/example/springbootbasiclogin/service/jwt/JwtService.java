package com.example.springbootbasiclogin.service.jwt;

import com.example.springbootbasiclogin.config.ApplicationPropertiesConfig;
import com.example.springbootbasiclogin.constant.AuthResponseCode;
import com.example.springbootbasiclogin.entity.Users;
import com.example.springbootbasiclogin.exception.CustomException;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.JwtParser;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.List;

@Service
@Slf4j
public class JwtService {

    public static final String CLAIM_TOKEN_TYPE = "token_type";
    public static final String CLAIM_USERNAME = "username";
    public static final String CLAIM_UID = "uid";
    public static final String CLAIM_FUSIONAUTH_ID = "fa_id";
    public static final String CLAIM_ISSUED_AT_MS = "iat_ms";
    private static final int MIN_KEY_BYTES = 32;

    private final ApplicationPropertiesConfig applicationProperties;
    private final SecretKey secretKey;
    private final JwtParser jwtParser;

    public JwtService(ApplicationPropertiesConfig applicationProperties) {
        this.applicationProperties = applicationProperties;
        String secret = applicationProperties.getAuth().getJwt().getSecret();
        if (secret == null || secret.isBlank()) {
            throw new CustomException(AuthResponseCode.AUTH_000105_INVALID_SECRET_KEY,
                    "JWT secret cannot be null or empty.");
        }
        byte[] secretBytes = secret.getBytes(StandardCharsets.UTF_8);
        if (secretBytes.length < MIN_KEY_BYTES) {
            throw new CustomException(AuthResponseCode.AUTH_000105_INVALID_SECRET_KEY,
                    "JWT secret must be at least " + MIN_KEY_BYTES
                            + " bytes (256 bits) for HMAC-SHA-256 security. Configured secret is only "
                            + secretBytes.length + " bytes.");
        }
        this.secretKey = Keys.hmacShaKeyFor(secretBytes);
        this.jwtParser = Jwts.parser().verifyWith(this.secretKey).build();
    }

    /**
     * Generates an access JWT keyed by the immutable FusionAuth UUID (falling back to username if unlinked).
     */
    public String generateAccessToken(Users user, List<String> roles) {
        Date now = new Date();
        long ttlMillis = applicationProperties.getAuth().getJwt().getAccessTokenTtl().toMillis();
        Date expiry = new Date(now.getTime() + ttlMillis);
        String subject = resolveSubject(user);

        var builder = Jwts.builder()
                .subject(subject)
                .claim(CLAIM_TOKEN_TYPE, "ACCESS")
                .claim(CLAIM_ISSUED_AT_MS, now.getTime())
                .claim(CLAIM_UID, user.getId())
                .claim("roles", roles);

        if (user.getUsername() != null) {
            builder.claim(CLAIM_USERNAME, user.getUsername());
        }
        if (user.getEmail() != null) {
            builder.claim("email", user.getEmail());
        }
        if (user.getFusionAuthUserId() != null && !user.getFusionAuthUserId().isBlank()) {
            builder.claim(CLAIM_FUSIONAUTH_ID, user.getFusionAuthUserId());
        }

        return builder
                .issuer(applicationProperties.getAuth().getJwt().getIssuer())
                .issuedAt(now)
                .expiration(expiry)
                .signWith(secretKey)
                .compact();
    }

    /**
     * Generates a refresh JWT keyed by the immutable FusionAuth UUID (falling back to username if unlinked).
     */
    public String generateRefreshToken(Users user) {
        Date now = new Date();
        long ttlMillis = applicationProperties.getAuth().getJwt().getRefreshTokenTtl().toMillis();
        Date expiry = new Date(now.getTime() + ttlMillis);
        String subject = resolveSubject(user);

        var builder = Jwts.builder()
                .subject(subject)
                .claim(CLAIM_TOKEN_TYPE, "REFRESH")
                .claim(CLAIM_ISSUED_AT_MS, now.getTime());

        if (user.getUsername() != null) {
            builder.claim(CLAIM_USERNAME, user.getUsername());
        }

        return builder
                .issuer(applicationProperties.getAuth().getJwt().getIssuer())
                .issuedAt(now)
                .expiration(expiry)
                .signWith(secretKey)
                .compact();
    }

    public static Instant extractIssuedAt(Claims claims) {
        Number iatMs = claims.get(CLAIM_ISSUED_AT_MS, Number.class);
        if (iatMs != null) {
            return Instant.ofEpochMilli(iatMs.longValue());
        }
        return claims.getIssuedAt() != null ? claims.getIssuedAt().toInstant() : null;
    }

    public static String resolveSubject(Users user) {
        if (user.getFusionAuthUserId() != null && !user.getFusionAuthUserId().isBlank()) {
            return user.getFusionAuthUserId();
        }
        return user.getUsername();
    }

    public Claims parseAndValidateToken(String token) {
        try {
            return jwtParser.parseSignedClaims(token).getPayload();
        } catch (JwtException | IllegalArgumentException e) {
            log.warn("Invalid JWT token: {}", e.getMessage());
            throw new CustomException(AuthResponseCode.AUTH_000108_INVALID_JWT_OR_ACCESS_TOKEN, e);
        }
    }

    public boolean isTokenType(Claims claims, String expectedTokenType) {
        String tokenType = claims.get(CLAIM_TOKEN_TYPE, String.class);
        return expectedTokenType.equalsIgnoreCase(tokenType);
    }
}
