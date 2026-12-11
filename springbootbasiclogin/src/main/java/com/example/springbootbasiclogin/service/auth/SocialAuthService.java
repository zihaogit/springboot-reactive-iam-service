package com.example.springbootbasiclogin.service.auth;

import com.example.springbootbasiclogin.config.ApplicationPropertiesConfig;
import com.example.springbootbasiclogin.config.JwtAuthenticationWebFilter;
import com.example.springbootbasiclogin.constant.AuthResponseCode;
import com.example.springbootbasiclogin.dto.auth.TokenResponse;
import com.example.springbootbasiclogin.entity.Users;
import com.example.springbootbasiclogin.exception.CustomException;
import com.example.springbootbasiclogin.helper.RoleSyncHelper;
import com.example.springbootbasiclogin.helper.UserStubSyncHelper;
import com.example.springbootbasiclogin.repo.UserRepository;
import com.example.springbootbasiclogin.service.fusionauth.FusionAuthUserService;
import com.example.springbootbasiclogin.service.jwt.JwtService;
import com.example.springbootbasiclogin.util.SanitizeUtil;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Service;
import org.springframework.web.reactive.function.BodyInserters;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.util.UriComponentsBuilder;
import reactor.core.publisher.Mono;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

@Service
@Slf4j
@RequiredArgsConstructor
public class SocialAuthService {

    private static final Pattern UUID_PATTERN = Pattern.compile("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$");

    private final WebClient fusionAuthWebClient;
    private final ApplicationPropertiesConfig applicationProperties;
    private final UserRepository userRepository;
    private final AuthService authService;
    private final RoleSyncHelper roleSyncHelper;
    private final UserStubSyncHelper userStubSyncHelper;
    private final FusionAuthUserService fusionAuthUserService;
    private final org.springframework.data.redis.core.ReactiveRedisTemplate<String, String> redisTemplate;

    private final Map<String, String> idpCache = new ConcurrentHashMap<>();

    @EventListener(ApplicationReadyEvent.class)
    public void initIdpCache() {
        refreshIdpCache()
                .subscribe(
                        null,
                        error -> log.warn("Error refreshing FusionAuth identity provider cache: {}", error.getMessage())
                );
    }

    public Mono<Void> refreshIdpCache() {
        ApplicationPropertiesConfig.FusionAuthProperties config = applicationProperties.getAuth().getFusionauth();
        if (config.getApiKey() == null || config.getApiKey().isBlank()) {
            return Mono.empty();
        }
        return fusionAuthWebClient.get()
                .uri("/api/identity-provider")
                .header(HttpHeaders.AUTHORIZATION, config.getApiKey())
                .retrieve()
                .bodyToMono(new ParameterizedTypeReference<Map<String, Object>>() {})
                .timeout(Duration.ofSeconds(3))
                .doOnNext(response -> {
                    Object listObj = response.get("identityProviders");
                    if (listObj instanceof List<?> list) {
                        for (Object item : list) {
                            if (item instanceof Map<?, ?> map) {
                                String id = String.valueOf(map.get("id"));
                                String type = map.get("type") != null ? String.valueOf(map.get("type")).toLowerCase() : null;
                                String name = map.get("name") != null ? String.valueOf(map.get("name")).toLowerCase() : null;
                                if (id != null && !id.isBlank()) {
                                    if (type != null) {
                                        idpCache.put(type, id);
                                    }
                                    if (name != null) {
                                        idpCache.put(name, id);
                                    }
                                }
                            }
                        }
                        log.info("Loaded {} FusionAuth Identity Provider mappings: {}", idpCache.size(), idpCache.keySet());
                    }
                })
                .then()
                .onErrorResume(e -> {
                    log.warn("Could not pre-fetch FusionAuth identity providers: {}", e.getMessage());
                    return Mono.empty();
                });
    }

    public String resolveIdpHint(String provider) {
        if (provider == null || provider.isBlank()) {
            return null;
        }
        String p = provider.trim().toLowerCase();
        // If it's already a UUID, return as-is
        if (isUuid(p)) {
            return p;
        }
        // Check config map override
        Map<String, String> idpIds = applicationProperties.getAuth().getFusionauth().getIdpIds();
        if (idpIds != null) {
            String configValue = idpIds.get(p);
            if (configValue != null && !configValue.isBlank()) {
                return configValue;
            }
        }
        // Check dynamic cache, fallback to raw provider string
        return idpCache.getOrDefault(p, p);
    }

    private static boolean isUuid(String value) {
        return value != null && UUID_PATTERN.matcher(value).matches();
    }

    /**
     * Build the FusionAuth OAuth2 authorize URL.
     * If a provider is specified (e.g. google, facebook, twitter), idp_hint is
     * attached with its resolved IdP UUID.
     */
    public Mono<String> generateAndSaveOAuthState() {
        String state = UUID.randomUUID().toString();
        return redisTemplate.opsForValue()
                .set("oauth:state:" + state, "1", Duration.ofMinutes(10))
                .thenReturn(state);
    }

    public String getAuthorizeUrl(String provider) {
        return getAuthorizeUrl(provider, null);
    }

    public String getAuthorizeUrl(String provider, String state) {
        ApplicationPropertiesConfig.FusionAuthProperties config = applicationProperties.getAuth().getFusionauth();
        UriComponentsBuilder builder = UriComponentsBuilder.fromUriString(config.getBaseUrl())
                .path("/oauth2/authorize")
                .queryParam("client_id", config.getClientId())
                .queryParam("redirect_uri", config.getRedirectUri())
                .queryParam("response_type", "code")
                .queryParam("scope", "openid email profile");

        if (state != null && !state.isBlank()) {
            builder.queryParam("state", state);
        }

        if (provider != null && !provider.isBlank()) {
            String idpHint = resolveIdpHint(provider);
            builder.queryParam("idp_hint", idpHint);
        }

        return builder.encode().build().toUriString();
    }

    /**
     * Exchanges authorization code with FusionAuth, retrieves user profile,
     * provisions/updates the user in PostgreSQL, and issues application JWT tokens.
     */
    public Mono<TokenResponse> handleCallback(String code) {
        return handleCallback(code, null);
    }

    public Mono<TokenResponse> handleCallback(String code, String state) {
        if (code == null || code.isBlank()) {
            return Mono.error(new CustomException(AuthResponseCode.AUTH_000101_INVALID_OR_MISSING_PARAMETER));
        }

        if (state == null || state.isBlank()) {
            log.warn("OAuth2 callback rejected: missing state parameter");
            return Mono.error(new CustomException(AuthResponseCode.AUTH_000403_ACCESS_DENIED));
        }

        return redisTemplate.opsForValue().getAndDelete("oauth:state:" + state)
                .switchIfEmpty(Mono.error(new CustomException(AuthResponseCode.AUTH_000403_ACCESS_DENIED)))
                .then(exchangeCodeAndProvision(code));
    }

    private Mono<TokenResponse> exchangeCodeAndProvision(String code) {
        ApplicationPropertiesConfig.FusionAuthProperties config = applicationProperties.getAuth().getFusionauth();

        return fusionAuthWebClient.post()
                .uri("/oauth2/token")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body(BodyInserters.fromFormData("grant_type", "authorization_code")
                        .with("code", code)
                        .with("client_id", config.getClientId())
                        .with("client_secret", config.getClientSecret())
                        .with("redirect_uri", config.getRedirectUri()))
                .retrieve()
                .bodyToMono(new ParameterizedTypeReference<Map<String, Object>>() {
                })
                .onErrorMap(e -> {
                    log.error("Failed to exchange authorization code with FusionAuth: {}", e.getMessage());
                    return new CustomException(AuthResponseCode.AUTH_000112_SOCIAL_AUTH_FAILED, e);
                })
                .flatMap(tokenResponse -> {
                    String accessToken = (String) tokenResponse.get("access_token");
                    if (accessToken == null || accessToken.isBlank()) {
                        log.error("FusionAuth token response missing access_token");
                        return Mono
                                .error(new CustomException(AuthResponseCode.AUTH_000112_SOCIAL_AUTH_FAILED));
                    }
                    return fetchUserInfo(accessToken);
                })
                .flatMap(this::provisionAndGenerateTokens);
    }

    private Mono<Map<String, Object>> fetchUserInfo(String accessToken) {
        return fusionAuthWebClient.get()
                .uri("/oauth2/userinfo")
                .header(HttpHeaders.AUTHORIZATION, JwtAuthenticationWebFilter.BEARER_PREFIX + accessToken)
                .retrieve()
                .bodyToMono(new ParameterizedTypeReference<Map<String, Object>>() {
                })
                .onErrorMap(e -> {
                    log.error("Failed to fetch userinfo from FusionAuth: {}", e.getMessage());
                    return new CustomException(AuthResponseCode.AUTH_000112_SOCIAL_AUTH_FAILED, e);
                });
    }

    /**
     * Links or upserts the thin local DB stub and generates native JWT tokens.
     * Extended profile fields remain solely in FusionAuth.
     */
    private Mono<TokenResponse> provisionAndGenerateTokens(Map<String, Object> userInfo) {
        String email = (String) userInfo.get("email");
        String sub = (String) userInfo.get("sub");
        String preferredUsername = (String) userInfo.get("preferred_username");
        List<String> fusionAuthRoles = extractRoles(userInfo);

        String resolvedEmail = determineEmail(email, preferredUsername, sub);
        if (resolvedEmail == null) {
            return Mono.error(new CustomException(AuthResponseCode.AUTH_000150_EMAIL_IS_REQUIRED));
        }

        Object emailVerifiedObj = userInfo.get("email_verified");
        boolean isEmailVerified = Boolean.TRUE.equals(emailVerifiedObj) || "true".equalsIgnoreCase(String.valueOf(emailVerifiedObj));
        String defaultUsername = determineUsername(preferredUsername, resolvedEmail);

        Mono<Users> userMono = (sub != null && !sub.isBlank())
                ? userRepository.findByFusionAuthUserId(sub)
                : Mono.empty();

        return userMono
                .switchIfEmpty(Mono.defer(() -> {
                    if (!isEmailVerified) {
                        return Mono.empty();
                    }
                    return userRepository.findByEmail(resolvedEmail)
                            .flatMap(userByEmail -> {
                                if (sub != null && !sub.isBlank()) {
                                    userByEmail.setFusionAuthUserId(sub);
                                }
                                return userRepository.save(userByEmail);
                            });
                }))
                .flatMap(existingUser -> handleExistingUser(existingUser, sub, fusionAuthRoles))
                .switchIfEmpty(Mono.defer(() -> provisionNewUser(resolvedEmail, sub, defaultUsername, fusionAuthRoles)));
    }

    private String determineEmail(String email, String preferredUsername, String sub) {
        if (email != null && !email.isBlank()) {
            return email;
        }
        if (preferredUsername != null && !preferredUsername.isBlank()) {
            return preferredUsername + "@social.local";
        }
        if (sub != null && !sub.isBlank()) {
            return "user_" + sub.substring(0, Math.min(sub.length(), 8)) + "@social.local";
        }
        return null;
    }

    private String determineUsername(String preferredUsername, String resolvedEmail) {
        if (preferredUsername != null && !preferredUsername.isBlank()) {
            return preferredUsername;
        }
        return resolvedEmail.contains("@")
                ? resolvedEmail.substring(0, resolvedEmail.indexOf("@"))
                : "user_" + UUID.randomUUID().toString().substring(0, 8);
    }

    private Mono<TokenResponse> handleExistingUser(Users existingUser, String sub, List<String> fusionAuthRoles) {
        log.info("Returning social login for existing user: {}", SanitizeUtil.forLog(existingUser.getUsername()));
        existingUser.setActive(true);
        return userRepository.save(existingUser)
                .flatMap(saved -> fusionAuthUserService.evictProfileCache(sub)
                        .then(roleSyncHelper.syncRoles(saved.getId(), fusionAuthRoles))
                        .then(authService.generateTokensForUser(JwtService.resolveSubject(saved))));
    }

    private Mono<TokenResponse> provisionNewUser(String email, String sub,
                                                String defaultUsername, List<String> fusionAuthRoles) {
        log.info("First time social login. Provisioning thin stub for email: {}", SanitizeUtil.forLog(email));
        return userStubSyncHelper.resolveUniqueUsername(defaultUsername)
                .flatMap(uniqueUsername -> userStubSyncHelper.upsertStub(
                                sub, uniqueUsername, email, true, true, true)
                        .flatMap(savedUser -> fusionAuthUserService.evictProfileCache(sub)
                                .then(roleSyncHelper.syncRoles(savedUser.getId(), fusionAuthRoles))
                                .then(authService.generateTokensForUser(JwtService.resolveSubject(savedUser)))));
    }

    private List<String> extractRoles(Map<String, Object> userInfo) {
        Set<String> roles = new LinkedHashSet<>();
        Object rolesObj = userInfo.get("roles");
        if (rolesObj instanceof Collection<?> list) {
            for (Object r : list) {
                if (r != null) {
                    roles.add(r.toString());
                }
            }
        }
        Object regObj = userInfo.get("registrations");
        if (regObj instanceof Collection<?> regList) {
            for (Object reg : regList) {
                if (reg instanceof Map<?, ?> regMap) {
                    Object regRoles = regMap.get("roles");
                    if (regRoles instanceof Collection<?> rList) {
                        for (Object r : rList) {
                            if (r != null) {
                                roles.add(r.toString());
                            }
                        }
                    }
                }
            }
        }
        return new ArrayList<>(roles);
    }
}
