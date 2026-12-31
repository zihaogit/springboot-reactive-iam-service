package com.example.springbootbasiclogin.service.jwt;

import com.example.springbootbasiclogin.config.ApplicationPropertiesConfig;
import com.example.springbootbasiclogin.entity.Users;
import com.example.springbootbasiclogin.exception.CustomException;
import com.example.springbootbasiclogin.service.webhook.WebhookSecurityService;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class JwtServiceTest {

    private static ApplicationPropertiesConfig baseProps() {
        ApplicationPropertiesConfig props = new ApplicationPropertiesConfig();
        props.getAuth().getJwt().setSecret("super-secret-signing-key-with-at-least-32-bytes!");
        props.getAuth().getJwt().setAlgorithm("RS256");
        props.getAuth().getJwt().setKeyId("kid-v2");
        props.getAuth().getJwt().setIssuer("iam-test-issuer");
        props.getAuth().getJwt().setAudience("iam-test-audience");
        props.getAuth().getJwt().setAccessTokenTtl(Duration.ofMinutes(15));
        props.getAuth().getJwt().setRefreshTokenTtl(Duration.ofHours(24));
        return props;
    }

    private static Users sampleUser() {
        Users user = new Users();
        user.setId(42);
        user.setFusionAuthUserId("fa-user-uuid-1234");
        user.setUsername("alice");
        user.setEmail("alice@example.com");
        user.setActive(true);
        user.setVerified(true);
        return user;
    }

    @Test
    void rs256MintValidateAndJwksPublish() {
        JwtService jwtService = new JwtService(baseProps());
        Users user = sampleUser();

        String accessToken = jwtService.generateAccessToken(user, List.of("USER", "ADMIN"));
        JWTClaimsSet claims = jwtService.parseAndValidateToken(accessToken);

        assertThat(claims.getSubject()).isEqualTo("fa-user-uuid-1234");
        assertThat(claims.getJWTID()).isNotBlank();
        assertThat(claims.getIssuer()).isEqualTo("iam-test-issuer");
        assertThat(claims.getAudience()).contains("iam-test-audience");
        assertThat(jwtService.isTokenType(claims, "ACCESS")).isTrue();

        Map<String, Object> jwks = jwtService.getJwks();
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> keys = (List<Map<String, Object>>) jwks.get("keys");
        assertThat(keys).hasSize(1);
        assertThat(keys.get(0)).containsEntry("kty", "RSA")
                .containsEntry("alg", "RS256")
                .containsEntry("kid", "kid-v2");
        assertThat(keys.get(0).get("n")).isNotNull();
        assertThat(keys.get(0).get("e")).isNotNull();
    }

    @Test
    void supportsZeroDowntimeKeyRotationViaPreviousPublicKeys() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair oldPair = kpg.generateKeyPair();
        KeyPair newPair = kpg.generateKeyPair();

        String oldPrivPem = Base64.getEncoder().encodeToString(oldPair.getPrivate().getEncoded());
        String oldPubPem = Base64.getEncoder().encodeToString(oldPair.getPublic().getEncoded());
        String newPrivPem = Base64.getEncoder().encodeToString(newPair.getPrivate().getEncoded());
        String newPubPem = Base64.getEncoder().encodeToString(newPair.getPublic().getEncoded());

        // Mint token using old key (kid-v1)
        ApplicationPropertiesConfig oldProps = baseProps();
        oldProps.getAuth().getJwt().setKeyId("kid-v1");
        oldProps.getAuth().getJwt().setPrivateKeyPem(oldPrivPem);
        oldProps.getAuth().getJwt().setPublicKeyPem(oldPubPem);
        JwtService oldService = new JwtService(oldProps);
        String oldToken = oldService.generateAccessToken(sampleUser(), List.of("USER"));

        // Rotate to kid-v2 while keeping kid-v1 in previousPublicKeys
        ApplicationPropertiesConfig rotatedProps = baseProps();
        rotatedProps.getAuth().getJwt().setKeyId("kid-v2");
        rotatedProps.getAuth().getJwt().setPrivateKeyPem(newPrivPem);
        rotatedProps.getAuth().getJwt().setPublicKeyPem(newPubPem);
        rotatedProps.getAuth().getJwt().setPreviousPublicKeys(Map.of("kid-v1", oldPubPem));
        JwtService rotatedService = new JwtService(rotatedProps);

        // Both old and new tokens validate cleanly, and JWKS exposes both public keys
        assertThat(rotatedService.parseAndValidateToken(oldToken).getSubject()).isEqualTo("fa-user-uuid-1234");
        String newToken = rotatedService.generateAccessToken(sampleUser(), List.of("USER"));
        assertThat(rotatedService.parseAndValidateToken(newToken).getSubject()).isEqualTo("fa-user-uuid-1234");
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> keys = (List<Map<String, Object>>) rotatedService.getJwks().get("keys");
        assertThat(keys).hasSize(2);
    }

    @Test
    void rejectsHmacAlgorithmConfusionWhenConfiguredForRs256() throws Exception {
        ApplicationPropertiesConfig props = baseProps();
        JwtService rs256Service = new JwtService(props);

        JWTClaimsSet forgedClaims = new JWTClaimsSet.Builder()
                .subject("attacker")
                .issuer("iam-test-issuer")
                .audience("iam-test-audience")
                .expirationTime(Date.from(Instant.now().plusSeconds(300)))
                .build();
        SignedJWT forgedJwt = new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), forgedClaims);
        forgedJwt.sign(new MACSigner(props.getAuth().getJwt().getSecret().getBytes(StandardCharsets.UTF_8)));
        String forgedHs256 = forgedJwt.serialize();

        assertThatThrownBy(() -> rs256Service.parseAndValidateToken(forgedHs256))
                .isInstanceOf(CustomException.class);
    }

    @Test
    void rejectsUnsignedAndEncryptedJweTokens() {
        JwtService rs256Service = new JwtService(baseProps());

        String noneHeader = Base64.getUrlEncoder().withoutPadding()
                .encodeToString("{\"alg\":\"none\",\"typ\":\"JWT\"}".getBytes(StandardCharsets.UTF_8));
        String nonePayload = Base64.getUrlEncoder().withoutPadding()
                .encodeToString("{\"sub\":\"attacker\",\"iss\":\"iam-test-issuer\",\"aud\":\"iam-test-audience\"}".getBytes(StandardCharsets.UTF_8));
        String unsignedJwt = noneHeader + "." + nonePayload + ".";

        assertThatThrownBy(() -> rs256Service.parseAndValidateToken(unsignedJwt))
                .isInstanceOf(CustomException.class);

        String syntheticJwe = "eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00iLCJ6aXAiOiJERUYifQ.a.b.c.d";
        assertThatThrownBy(() -> rs256Service.parseAndValidateToken(syntheticJwe))
                .isInstanceOf(CustomException.class);
    }

    @Test
    void verifiesWebhookJwtSignatureAndRejectsTamperedPayload() throws Exception {
        String signingKey = "webhook-hmac-signing-key-at-least-32-bytes!";
        ApplicationPropertiesConfig props = new ApplicationPropertiesConfig();
        props.getAuth().getWebhook().setSignatureKey(signingKey);
        WebhookSecurityService webhookSecurityService =
                new WebhookSecurityService(props, null, null, ZoneId.of("UTC"));

        String payload = "{\"event\":{\"id\":\"evt-1\",\"type\":\"user.update.complete\"}}";
        String bodySha256 = Base64.getEncoder().encodeToString(
                MessageDigest.getInstance("SHA-256").digest(payload.getBytes(StandardCharsets.UTF_8)));

        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .claim("request_body_sha256", bodySha256)
                .expirationTime(Date.from(Instant.now().plusSeconds(300)))
                .build();
        SignedJWT signedJwt = new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), claims);
        signedJwt.sign(new MACSigner(signingKey.getBytes(StandardCharsets.UTF_8)));
        String jwtSig = signedJwt.serialize();

        assertThat(webhookSecurityService.verifyJwtSignature(payload, jwtSig)).isTrue();
        assertThat(webhookSecurityService.verifyJwtSignature(payload + " ", jwtSig)).isFalse();
        assertThat(webhookSecurityService.verifyJwtSignature(payload, jwtSig + "x")).isFalse();
    }
}
