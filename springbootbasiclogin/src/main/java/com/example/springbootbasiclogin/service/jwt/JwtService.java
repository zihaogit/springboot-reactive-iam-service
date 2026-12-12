package com.example.springbootbasiclogin.service.jwt;

import com.example.springbootbasiclogin.config.ApplicationPropertiesConfig;
import com.example.springbootbasiclogin.constant.AuthResponseCode;
import com.example.springbootbasiclogin.entity.Users;
import com.example.springbootbasiclogin.exception.CustomException;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwsHeader;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.JwtParser;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.UnsupportedJwtException;
import io.jsonwebtoken.security.Keys;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * JWT minting and verification service supporting asymmetric RS256 with JWKS key rotation (kid)
 * as well as backward-compatible HS256, enforcing issuer (iss), audience (aud), and unique jti claims.
 */
@Service
@Slf4j
public class JwtService {

    public static final String CLAIM_TOKEN_TYPE = "token_type";
    public static final String CLAIM_USERNAME = "username";
    public static final String CLAIM_UID = "uid";
    public static final String CLAIM_FUSIONAUTH_ID = "fa_id";
    public static final String CLAIM_ISSUED_AT_MS = "iat_ms";
    public static final String CLAIM_FAMILY_ID = "fid";
    private static final int MIN_KEY_BYTES = 32;

    private final ApplicationPropertiesConfig applicationProperties;
    private final String algorithm;
    private final String activeKeyId;
    private final Key signingKey;
    private final SecretKey hmacSecretKey;
    private final Map<String, RSAPublicKey> rsaVerificationKeys;
    private final JwtParser jwtParser;

    public JwtService(ApplicationPropertiesConfig applicationProperties) {
        this.applicationProperties = applicationProperties;
        ApplicationPropertiesConfig.JwtConfig jwtConfig = applicationProperties.getAuth().getJwt();

        String secret = jwtConfig.getSecret();
        if (secret == null || secret.isBlank()) {
            throw new CustomException(AuthResponseCode.AUTH_000105_INVALID_SECRET_KEY,
                    "JWT secret cannot be null or empty.");
        }
        byte[] secretBytes = secret.getBytes(StandardCharsets.UTF_8);
        if (secretBytes.length < MIN_KEY_BYTES) {
            throw new CustomException(AuthResponseCode.AUTH_000105_INVALID_SECRET_KEY,
                    "JWT secret must be at least " + MIN_KEY_BYTES
                            + " bytes (256 bits) for security. Configured secret is only "
                            + secretBytes.length + " bytes.");
        }
        this.hmacSecretKey = Keys.hmacShaKeyFor(secretBytes);

        String configuredAlg = jwtConfig.getAlgorithm() != null
                ? jwtConfig.getAlgorithm().trim().toUpperCase(Locale.ROOT)
                : "RS256";
        this.algorithm = ("HS256".equals(configuredAlg)) ? "HS256" : "RS256";
        this.activeKeyId = (jwtConfig.getKeyId() != null && !jwtConfig.getKeyId().isBlank())
                ? jwtConfig.getKeyId().trim()
                : "iam-key-1";

        Map<String, RSAPublicKey> pubKeys = new LinkedHashMap<>();

        if ("RS256".equals(this.algorithm)) {
            KeyPair keyPair = loadOrGenerateRsaKeyPair(jwtConfig);
            this.signingKey = keyPair.getPrivate();
            pubKeys.put(this.activeKeyId, (RSAPublicKey) keyPair.getPublic());

            if (jwtConfig.getPreviousPublicKeys() != null) {
                for (Map.Entry<String, String> entry : jwtConfig.getPreviousPublicKeys().entrySet()) {
                    if (entry.getKey() != null && !entry.getKey().isBlank()
                            && entry.getValue() != null && !entry.getValue().isBlank()) {
                        pubKeys.put(entry.getKey().trim(), parseRsaPublicKey(entry.getValue()));
                    }
                }
            }
            log.info("JwtService initialized in asymmetric RS256 mode with active kid='{}' ({} JWKS public key(s))",
                    this.activeKeyId, pubKeys.size());
        } else {
            this.signingKey = this.hmacSecretKey;
            log.info("JwtService initialized in symmetric HS256 mode");
        }

        this.rsaVerificationKeys = Collections.unmodifiableMap(pubKeys);

        String expectedIssuer = jwtConfig.getIssuer();
        String expectedAudience = (jwtConfig.getAudience() != null && !jwtConfig.getAudience().isBlank())
                ? jwtConfig.getAudience()
                : "iam-clients";

        this.jwtParser = Jwts.parser()
                .keyLocator(header -> {
                    if (header instanceof JwsHeader jwsHeader) {
                        return resolveVerificationKey(jwsHeader);
                    }
                    throw new UnsupportedJwtException("Encrypted JWE tokens are not supported");
                })
                .requireIssuer(expectedIssuer)
                .requireAudience(expectedAudience)
                .build();
    }

    private Key resolveVerificationKey(JwsHeader header) {
        String headerAlg = header.getAlgorithm();
        if (headerAlg == null || "none".equalsIgnoreCase(headerAlg)) {
            throw new JwtException("Unsupported or missing JWT alg header");
        }
        // Prevent algorithm confusion: RS* tokens MUST verify with RSA public keys only
        if (headerAlg.startsWith("RS")) {
            if (rsaVerificationKeys.isEmpty()) {
                throw new JwtException("No RSA verification keys configured");
            }
            String kid = header.getKeyId();
            if (kid != null && rsaVerificationKeys.containsKey(kid)) {
                return rsaVerificationKeys.get(kid);
            }
            if (kid == null && rsaVerificationKeys.containsKey(activeKeyId)) {
                return rsaVerificationKeys.get(activeKeyId);
            }
            throw new JwtException("Unknown JWT key id (kid): " + kid);
        }
        // HS* tokens MUST verify with HMAC key only, and only if HS256 is explicitly allowed
        if ("HS256".equalsIgnoreCase(headerAlg) && "HS256".equals(this.algorithm)) {
            return hmacSecretKey;
        }
        throw new JwtException("Disallowed JWT signing algorithm: " + headerAlg);
    }

    public String generateAccessToken(Users user, List<String> roles) {
        Date now = new Date();
        long ttlMillis = applicationProperties.getAuth().getJwt().getAccessTokenTtl().toMillis();
        Date expiry = new Date(now.getTime() + ttlMillis);
        String subject = resolveSubject(user);
        String jti = UUID.randomUUID().toString();

        var builder = Jwts.builder()
                .id(jti)
                .subject(subject)
                .claim(CLAIM_TOKEN_TYPE, "ACCESS")
                .claim(CLAIM_ISSUED_AT_MS, now.getTime())
                .claim(CLAIM_UID, user.getId())
                .claim("roles", roles);

        if ("RS256".equals(this.algorithm)) {
            builder.header().keyId(this.activeKeyId).and();
        }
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
                .audience().add(resolveAudience()).and()
                .issuedAt(now)
                .expiration(expiry)
                .signWith(signingKey)
                .compact();
    }

    public String generateRefreshToken(Users user) {
        return generateRefreshToken(user, UUID.randomUUID().toString());
    }

    public String generateRefreshToken(Users user, String familyId) {
        Date now = new Date();
        long ttlMillis = applicationProperties.getAuth().getJwt().getRefreshTokenTtl().toMillis();
        Date expiry = new Date(now.getTime() + ttlMillis);
        String subject = resolveSubject(user);
        String jti = UUID.randomUUID().toString();
        String effectiveFamilyId = (familyId != null && !familyId.isBlank()) ? familyId : UUID.randomUUID().toString();

        var builder = Jwts.builder()
                .id(jti)
                .subject(subject)
                .claim(CLAIM_TOKEN_TYPE, "REFRESH")
                .claim(CLAIM_ISSUED_AT_MS, now.getTime())
                .claim(CLAIM_FAMILY_ID, effectiveFamilyId);

        if ("RS256".equals(this.algorithm)) {
            builder.header().keyId(this.activeKeyId).and();
        }
        if (user.getUsername() != null) {
            builder.claim(CLAIM_USERNAME, user.getUsername());
        }

        return builder
                .issuer(applicationProperties.getAuth().getJwt().getIssuer())
                .audience().add(resolveAudience()).and()
                .issuedAt(now)
                .expiration(expiry)
                .signWith(signingKey)
                .compact();
    }

    /**
     * Returns the RFC 7517 JSON Web Key Set (JWKS) for public-key JWT verification by downstream services.
     */
    public Map<String, Object> getJwks() {
        List<Map<String, Object>> keys = new ArrayList<>();
        for (Map.Entry<String, RSAPublicKey> entry : rsaVerificationKeys.entrySet()) {
            RSAPublicKey pub = entry.getValue();
            Map<String, Object> jwk = new LinkedHashMap<>();
            jwk.put("kty", "RSA");
            jwk.put("use", "sig");
            jwk.put("alg", "RS256");
            jwk.put("kid", entry.getKey());
            jwk.put("n", base64UrlUnsigned(pub.getModulus()));
            jwk.put("e", base64UrlUnsigned(pub.getPublicExponent()));
            keys.add(jwk);
        }
        return Map.of("keys", keys);
    }

    public String getAlgorithm() {
        return algorithm;
    }

    public String getActiveKeyId() {
        return activeKeyId;
    }

    public static Instant extractIssuedAt(Claims claims) {
        Number iatMs = claims.get(CLAIM_ISSUED_AT_MS, Number.class);
        if (iatMs != null) {
            return Instant.ofEpochMilli(iatMs.longValue());
        }
        return claims.getIssuedAt() != null ? claims.getIssuedAt().toInstant() : null;
    }

    public static String extractFamilyId(Claims claims) {
        return claims.get(CLAIM_FAMILY_ID, String.class);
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

    private String resolveAudience() {
        String aud = applicationProperties.getAuth().getJwt().getAudience();
        return (aud != null && !aud.isBlank()) ? aud : "iam-clients";
    }

    private static KeyPair loadOrGenerateRsaKeyPair(ApplicationPropertiesConfig.JwtConfig jwtConfig) {
        String privPem = jwtConfig.getPrivateKeyPem();
        String pubPem = jwtConfig.getPublicKeyPem();
        if (privPem != null && !privPem.isBlank()) {
            PrivateKey privateKey = parseRsaPrivateKey(privPem);
            PublicKey publicKey;
            if (pubPem != null && !pubPem.isBlank()) {
                publicKey = parseRsaPublicKey(pubPem);
            } else if (privateKey instanceof RSAPrivateCrtKey crtKey) {
                try {
                    RSAPublicKeySpec pubSpec = new RSAPublicKeySpec(crtKey.getModulus(), crtKey.getPublicExponent());
                    publicKey = KeyFactory.getInstance("RSA").generatePublic(pubSpec);
                } catch (Exception e) {
                    throw new CustomException(AuthResponseCode.AUTH_000105_INVALID_SECRET_KEY,
                            "Failed to derive RSA public key from private key: " + e.getMessage());
                }
            } else {
                throw new CustomException(AuthResponseCode.AUTH_000105_INVALID_SECRET_KEY,
                        "JWT_PUBLIC_KEY_PEM must be provided when private key is not RSAPrivateCrtKey");
            }
            return new KeyPair(publicKey, privateKey);
        }

        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
            kpg.initialize(2048);
            log.warn("JWT_PRIVATE_KEY_PEM not configured — generated ephemeral 2048-bit RSA keypair (configure PEM keys for multi-replica production)");
            return kpg.generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException("Failed to generate RSA keypair", e);
        }
    }

    private static PrivateKey parseRsaPrivateKey(String pem) {
        try {
            String sanitized = pem
                    .replace("-----BEGIN PRIVATE KEY-----", "")
                    .replace("-----END PRIVATE KEY-----", "")
                    .replace("\\n", "")
                    .replaceAll("\\s+", "");
            byte[] der = Base64.getDecoder().decode(sanitized);
            return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(der));
        } catch (Exception e) {
            throw new CustomException(AuthResponseCode.AUTH_000105_INVALID_SECRET_KEY,
                    "Invalid RSA PKCS#8 private key PEM: " + e.getMessage());
        }
    }

    private static RSAPublicKey parseRsaPublicKey(String pem) {
        try {
            String sanitized = pem
                    .replace("-----BEGIN PUBLIC KEY-----", "")
                    .replace("-----END PUBLIC KEY-----", "")
                    .replace("\\n", "")
                    .replaceAll("\\s+", "");
            byte[] der = Base64.getDecoder().decode(sanitized);
            return (RSAPublicKey) KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(der));
        } catch (Exception e) {
            throw new CustomException(AuthResponseCode.AUTH_000105_INVALID_SECRET_KEY,
                    "Invalid RSA X.509 public key PEM: " + e.getMessage());
        }
    }

    private static String base64UrlUnsigned(BigInteger value) {
        byte[] bytes = value.toByteArray();
        if (bytes.length > 1 && bytes[0] == 0) {
            byte[] trimmed = new byte[bytes.length - 1];
            System.arraycopy(bytes, 1, trimmed, 0, trimmed.length);
            bytes = trimmed;
        }
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
