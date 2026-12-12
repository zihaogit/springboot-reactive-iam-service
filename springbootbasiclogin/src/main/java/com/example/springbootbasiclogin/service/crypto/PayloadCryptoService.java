package com.example.springbootbasiclogin.service.crypto;

import com.example.springbootbasiclogin.config.ApplicationPropertiesConfig;
import com.example.springbootbasiclogin.constant.AuthResponseCode;
import com.example.springbootbasiclogin.exception.CustomException;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * Authenticated AES-256-GCM encryption for sensitive payloads (such as bulk registration
 * credentials) transiting Kafka topics, retry topics, and dead-letter topics.
 */
@Service
@Slf4j
public class PayloadCryptoService {

    private static final String PREFIX = "enc:v1:";
    private static final String CIPHER_ALGORITHM = "AES/GCM/NoPadding";
    private static final int GCM_IV_LENGTH_BYTES = 12;
    private static final int GCM_TAG_LENGTH_BITS = 128;
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final SecretKey secretKey;

    public PayloadCryptoService(ApplicationPropertiesConfig properties) {
        String configuredKey = properties.getAuth().getBulk().getEncryptionKey();
        String seedMaterial = (configuredKey != null && !configuredKey.isBlank())
                ? configuredKey
                : ("iam-bulk-aes-gcm-v1:" + properties.getAuth().getJwt().getSecret());
        this.secretKey = deriveAes256Key(seedMaterial);
    }

    public String encrypt(String plaintext) {
        if (plaintext == null) {
            return null;
        }
        try {
            byte[] iv = new byte[GCM_IV_LENGTH_BYTES];
            SECURE_RANDOM.nextBytes(iv);

            Cipher cipher = Cipher.getInstance(CIPHER_ALGORITHM);
            cipher.init(Cipher.ENCRYPT_MODE, secretKey, new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv));
            byte[] ciphertext = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));

            ByteBuffer buffer = ByteBuffer.allocate(iv.length + ciphertext.length);
            buffer.put(iv);
            buffer.put(ciphertext);
            return PREFIX + Base64.getEncoder().encodeToString(buffer.array());
        } catch (GeneralSecurityException e) {
            log.error("Failed to encrypt payload with AES-GCM: {}", e.getMessage());
            throw new CustomException(AuthResponseCode.AUTH_000500_SERVER_ERROR, e);
        }
    }

    public String decrypt(String encryptedPayload) {
        if (encryptedPayload == null) {
            return null;
        }
        if (!encryptedPayload.startsWith(PREFIX)) {
            throw new IllegalArgumentException("Payload is not in expected encrypted format");
        }
        try {
            byte[] decoded = Base64.getDecoder().decode(encryptedPayload.substring(PREFIX.length()));
            if (decoded.length <= GCM_IV_LENGTH_BYTES) {
                throw new IllegalArgumentException("Encrypted payload too short");
            }
            ByteBuffer buffer = ByteBuffer.wrap(decoded);
            byte[] iv = new byte[GCM_IV_LENGTH_BYTES];
            buffer.get(iv);
            byte[] ciphertext = new byte[buffer.remaining()];
            buffer.get(ciphertext);

            Cipher cipher = Cipher.getInstance(CIPHER_ALGORITHM);
            cipher.init(Cipher.DECRYPT_MODE, secretKey, new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv));
            byte[] plaintext = cipher.doFinal(ciphertext);
            return new String(plaintext, StandardCharsets.UTF_8);
        } catch (GeneralSecurityException e) {
            log.error("Failed to decrypt AES-GCM payload: {}", e.getMessage());
            throw new CustomException(AuthResponseCode.AUTH_000500_SERVER_ERROR, e);
        }
    }

    public boolean isEncrypted(String value) {
        return value != null && value.startsWith(PREFIX);
    }

    private static SecretKey deriveAes256Key(String material) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] keyBytes = digest.digest(material.getBytes(StandardCharsets.UTF_8));
            return new SecretKeySpec(keyBytes, "AES");
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
