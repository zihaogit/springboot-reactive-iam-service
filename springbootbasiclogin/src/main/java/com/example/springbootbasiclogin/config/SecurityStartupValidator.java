package com.example.springbootbasiclogin.config;

import com.example.springbootbasiclogin.constant.AuthResponseCode;
import com.example.springbootbasiclogin.exception.CustomException;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Validates critical security settings at application startup.
 * Enforces strong secrets, RS256 key configuration, internal CronJob token, and bulk payload encryption key in prod.
 */
@Component
@Slf4j
@RequiredArgsConstructor
public class SecurityStartupValidator implements ApplicationRunner {

    private static final int MIN_KEY_BYTES = 32;
    private static final Set<String> WEAK_DEFAULTS = Set.of(
            "root", "admin", "password", "changemeredispass", "secret123", "admin12345"
    );

    private final Environment environment;
    private final ApplicationPropertiesConfig applicationProperties;

    @Override
    public void run(ApplicationArguments args) {
        List<String> activeProfiles = Arrays.asList(environment.getActiveProfiles());
        boolean isProd = activeProfiles.contains("prod") || activeProfiles.contains("production");

        String jwtSecret = applicationProperties.getAuth().getJwt().getSecret();
        if (jwtSecret == null || jwtSecret.isBlank()
                || jwtSecret.trim().startsWith("<your-")
                || jwtSecret.getBytes(StandardCharsets.UTF_8).length < MIN_KEY_BYTES) {
            throw new CustomException(AuthResponseCode.AUTH_000105_INVALID_SECRET_KEY,
                    "CRITICAL SECURITY VIOLATION: JWT_SECRET must be set via environment variable and be at least 32 bytes long!");
        }

        if (isProd) {
            validateProdSecret("JWT_SECRET", jwtSecret);

            if ("RS256".equalsIgnoreCase(applicationProperties.getAuth().getJwt().getAlgorithm())) {
                validateProdSecret("JWT_PRIVATE_KEY_PEM", applicationProperties.getAuth().getJwt().getPrivateKeyPem());
            }

            String internalJobToken = applicationProperties.getAuth().getInternalJob().getToken();
            validateProdSecret("INTERNAL_JOB_TOKEN", internalJobToken);
            if (internalJobToken.getBytes(StandardCharsets.UTF_8).length < MIN_KEY_BYTES) {
                throw new CustomException(AuthResponseCode.AUTH_000105_INVALID_SECRET_KEY,
                        "CRITICAL SECURITY VIOLATION: INTERNAL_JOB_TOKEN must be at least 32 bytes long in production!");
            }

            String bulkEncKey = applicationProperties.getAuth().getBulk().getEncryptionKey();
            validateProdSecret("BULK_ENCRYPTION_KEY", bulkEncKey);
            if (bulkEncKey.getBytes(StandardCharsets.UTF_8).length < MIN_KEY_BYTES) {
                throw new CustomException(AuthResponseCode.AUTH_000105_INVALID_SECRET_KEY,
                        "CRITICAL SECURITY VIOLATION: BULK_ENCRYPTION_KEY must be at least 32 bytes long in production!");
            }

            String webhookSecret = applicationProperties.getAuth().getWebhook().getSecret();
            validateProdSecret("FUSIONAUTH_WEBHOOK_SECRET", webhookSecret);

            String webhookSignatureKey = applicationProperties.getAuth().getWebhook().getSignatureKey();
            validateProdSecret("FUSIONAUTH_WEBHOOK_SIGNATURE_KEY", webhookSignatureKey);
            if (webhookSignatureKey.getBytes(StandardCharsets.UTF_8).length < MIN_KEY_BYTES) {
                throw new CustomException(AuthResponseCode.AUTH_000105_INVALID_SECRET_KEY,
                        "CRITICAL SECURITY VIOLATION: FUSIONAUTH_WEBHOOK_SIGNATURE_KEY must be at least 32 bytes long in production!");
            }

            validateProdSecret("POSTGRES_PASSWORD", applicationProperties.getSpring().getR2dbc().getPassword());
            validateProdSecret("FUSIONAUTH_CLIENT_SECRET", applicationProperties.getAuth().getFusionauth().getClientSecret());
            validateProdSecret("FUSIONAUTH_API_KEY", applicationProperties.getAuth().getFusionauth().getApiKey());

            String mailProvider = applicationProperties.getAuth().getMailConfig().getProvider();
            if ("log".equalsIgnoreCase(mailProvider)) {
                throw new CustomException(AuthResponseCode.AUTH_000105_INVALID_SECRET_KEY,
                        "CRITICAL SECURITY VIOLATION: auth.mail-config.provider cannot be 'log' in production!");
            }
        }
    }

    private void validateProdSecret(String name, String value) {
        if (value == null || value.isBlank() || isWeakOrPlaceholder(value)) {
            throw new CustomException(AuthResponseCode.AUTH_000105_INVALID_SECRET_KEY,
                    "CRITICAL SECURITY VIOLATION: " + name + " must be configured with a strong non-default secret in production!");
        }
    }

    private boolean isWeakOrPlaceholder(String value) {
        String normalized = value.trim().toLowerCase(Locale.ROOT);
        return WEAK_DEFAULTS.contains(normalized)
                || normalized.startsWith("dummy-")
                || normalized.startsWith("<your-");
    }
}
