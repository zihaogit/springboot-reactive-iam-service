package com.example.springbootbasiclogin.service.jwt;

import com.example.springbootbasiclogin.config.ApplicationPropertiesConfig;
import com.example.springbootbasiclogin.constant.AuthResponseCode;
import com.example.springbootbasiclogin.entity.Users;
import com.example.springbootbasiclogin.exception.CustomException;
import com.example.springbootbasiclogin.util.SanitizeUtil;
import com.nimbusds.jose.Algorithm;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.MACVerifier;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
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
import java.text.ParseException;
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
    private final byte[] hmacSecretBytes;
    private final JWSSigner jwsSigner;
    private final Map<String, RSAPublicKey> rsaVerificationKeys;
    private final String expectedIssuer;
    private final String expectedAudience;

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
        this.hmacSecretBytes = secretBytes.clone();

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
            this.jwsSigner = new RSASSASigner(keyPair.getPrivate());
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
            try {
                this.jwsSigner = new MACSigner(this.hmacSecretBytes);
            } catch (JOSEException e) {
                throw new CustomException(AuthResponseCode.AUTH_000105_INVALID_SECRET_KEY, e);
            }
            log.info("JwtService initialized in symmetric HS256 mode");
        }

        this.rsaVerificationKeys = Collections.unmodifiableMap(pubKeys);
        this.expectedIssuer = jwtConfig.getIssuer();
        this.expectedAudience = (jwtConfig.getAudience() != null && !jwtConfig.getAudience().isBlank())
                ? jwtConfig.getAudience()
                : "iam-clients";
    }

    private JWSVerifier resolveVerifier(JWSHeader header) throws JOSEException {
        Algorithm headerAlg = header.getAlgorithm();
        if (headerAlg == null || Algorithm.NONE.equals(headerAlg)) {
            throw new CustomException(AuthResponseCode.AUTH_000108_INVALID_JWT_OR_ACCESS_TOKEN,
                    "Unsupported or missing JWT alg header");
        }
        if (header.getCustomParam("zip") != null) {
            throw new CustomException(AuthResponseCode.AUTH_000108_INVALID_JWT_OR_ACCESS_TOKEN,
                    "Compressed JWT tokens are not supported");
        }
        // Prevent algorithm confusion: RS* tokens MUST verify with RSA public keys only
        if (headerAlg instanceof JWSAlgorithm jwsAlg && JWSAlgorithm.Family.RSA.contains(jwsAlg)) {
            if (!"RS256".equals(this.algorithm) || rsaVerificationKeys.isEmpty()) {
                throw new CustomException(AuthResponseCode.AUTH_000108_INVALID_JWT_OR_ACCESS_TOKEN,
                        "No RSA verification keys configured");
            }
            String kid = header.getKeyID();
            if (kid != null && rsaVerificationKeys.containsKey(kid)) {
                return new RSASSAVerifier(rsaVerificationKeys.get(kid));
            }
            if (kid == null && rsaVerificationKeys.containsKey(activeKeyId)) {
                return new RSASSAVerifier(rsaVerificationKeys.get(activeKeyId));
            }
            throw new CustomException(AuthResponseCode.AUTH_000108_INVALID_JWT_OR_ACCESS_TOKEN,
                    "Unknown JWT key id (kid): " + kid);
        }
        // HS* tokens MUST verify with HMAC key only, and only if HS256 is explicitly allowed
        if (JWSAlgorithm.HS256.equals(headerAlg) && "HS256".equals(this.algorithm)) {
            return new MACVerifier(this.hmacSecretBytes);
        }
        throw new CustomException(AuthResponseCode.AUTH_000108_INVALID_JWT_OR_ACCESS_TOKEN,
                "Disallowed JWT signing algorithm: " + headerAlg.getName());
    }

    public String generateAccessToken(Users user, List<String> roles) {
        Date now = new Date();
        long ttlMillis = applicationProperties.getAuth().getJwt().getAccessTokenTtl().toMillis();
        Date expiry = new Date(now.getTime() + ttlMillis);
        String subject = resolveSubject(user);
        String jti = UUID.randomUUID().toString();

        JWSHeader header = buildSigningHeader();
        JWTClaimsSet.Builder claimsBuilder = new JWTClaimsSet.Builder()
                .jwtID(jti)
                .subject(subject)
                .claim(CLAIM_TOKEN_TYPE, "ACCESS")
                .claim(CLAIM_ISSUED_AT_MS, now.getTime())
                .claim(CLAIM_UID, user.getId())
                .claim("roles", roles)
                .issuer(applicationProperties.getAuth().getJwt().getIssuer())
                .audience(resolveAudience())
                .issueTime(now)
                .expirationTime(expiry);

        if (user.getUsername() != null) {
            claimsBuilder.claim(CLAIM_USERNAME, user.getUsername());
        }
        if (user.getEmail() != null) {
            claimsBuilder.claim("email", user.getEmail());
        }
        if (user.getFusionAuthUserId() != null && !user.getFusionAuthUserId().isBlank()) {
            claimsBuilder.claim(CLAIM_FUSIONAUTH_ID, user.getFusionAuthUserId());
        }

        return signJwt(header, claimsBuilder.build());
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

        JWSHeader header = buildSigningHeader();
        JWTClaimsSet.Builder claimsBuilder = new JWTClaimsSet.Builder()
                .jwtID(jti)
                .subject(subject)
                .claim(CLAIM_TOKEN_TYPE, "REFRESH")
                .claim(CLAIM_ISSUED_AT_MS, now.getTime())
                .claim(CLAIM_FAMILY_ID, effectiveFamilyId)
                .issuer(applicationProperties.getAuth().getJwt().getIssuer())
                .audience(resolveAudience())
                .issueTime(now)
                .expirationTime(expiry);

        if (user.getUsername() != null) {
            claimsBuilder.claim(CLAIM_USERNAME, user.getUsername());
        }

        return signJwt(header, claimsBuilder.build());
    }

    private JWSHeader buildSigningHeader() {
        if ("RS256".equals(this.algorithm)) {
            return new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(this.activeKeyId).build();
        }
        return new JWSHeader.Builder(JWSAlgorithm.HS256).build();
    }

    private String signJwt(JWSHeader header, JWTClaimsSet claimsSet) {
        SignedJWT signedJwt = new SignedJWT(header, claimsSet);
        try {
            signedJwt.sign(this.jwsSigner);
            return signedJwt.serialize();
        } catch (JOSEException e) {
            throw new IllegalStateException("Failed to sign JWT", e);
        }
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

    public static Instant extractIssuedAt(JWTClaimsSet claims) {
        Object iatMs = claims.getClaim(CLAIM_ISSUED_AT_MS);
        if (iatMs instanceof Number number) {
            return Instant.ofEpochMilli(number.longValue());
        }
        return claims.getIssueTime() != null ? claims.getIssueTime().toInstant() : null;
    }

    public static String extractFamilyId(JWTClaimsSet claims) {
        return getStringClaim(claims, CLAIM_FAMILY_ID);
    }

    public static String getStringClaim(JWTClaimsSet claims, String claimName) {
        if (claims == null || claimName == null) {
            return null;
        }
        Object val = claims.getClaim(claimName);
        return val instanceof String s ? s : null;
    }

    public static String resolveSubject(Users user) {
        if (user.getFusionAuthUserId() != null && !user.getFusionAuthUserId().isBlank()) {
            return user.getFusionAuthUserId();
        }
        return user.getUsername();
    }

    public JWTClaimsSet parseAndValidateToken(String token) {
        if (token == null || token.isBlank()) {
            throw new CustomException(AuthResponseCode.AUTH_000108_INVALID_JWT_OR_ACCESS_TOKEN);
        }
        try {
            // Strictly parses JWS (3-part compact serialization), rejecting JWE (5-part) and PlainJWT (alg=none)
            SignedJWT signedJwt = SignedJWT.parse(token);
            JWSVerifier verifier = resolveVerifier(signedJwt.getHeader());
            if (!signedJwt.verify(verifier)) {
                throw new CustomException(AuthResponseCode.AUTH_000108_INVALID_JWT_OR_ACCESS_TOKEN,
                        "JWT signature verification failed");
            }

            JWTClaimsSet claims = signedJwt.getJWTClaimsSet();
            Date now = new Date();
            Date exp = claims.getExpirationTime();
            if (exp == null || !exp.after(now)) {
                throw new CustomException(AuthResponseCode.AUTH_000108_INVALID_JWT_OR_ACCESS_TOKEN,
                        "JWT token expired or missing exp claim");
            }
            Date nbf = claims.getNotBeforeTime();
            if (nbf != null && nbf.after(now)) {
                throw new CustomException(AuthResponseCode.AUTH_000108_INVALID_JWT_OR_ACCESS_TOKEN,
                        "JWT token not yet valid");
            }
            if (expectedIssuer != null && !expectedIssuer.equals(claims.getIssuer())) {
                throw new CustomException(AuthResponseCode.AUTH_000108_INVALID_JWT_OR_ACCESS_TOKEN,
                        "Invalid JWT issuer");
            }
            if (claims.getAudience() == null || !claims.getAudience().contains(expectedAudience)) {
                throw new CustomException(AuthResponseCode.AUTH_000108_INVALID_JWT_OR_ACCESS_TOKEN,
                        "Invalid JWT audience");
            }
            return claims;
        } catch (CustomException e) {
            log.warn("Invalid JWT token: {}", SanitizeUtil.forLog(e.getMessage()));
            throw e;
        } catch (ParseException | JOSEException | IllegalArgumentException e) {
            log.warn("Invalid JWT token: {}", SanitizeUtil.forLog(e.getMessage()));
            throw new CustomException(AuthResponseCode.AUTH_000108_INVALID_JWT_OR_ACCESS_TOKEN, e);
        }
    }

    public boolean isTokenType(JWTClaimsSet claims, String expectedTokenType) {
        String tokenType = getStringClaim(claims, CLAIM_TOKEN_TYPE);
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
