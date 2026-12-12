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
import com.example.springbootbasiclogin.service.audit.SecurityAuditService;
import com.example.springbootbasiclogin.service.fusionauth.FusionAuthUserService;
import com.example.springbootbasiclogin.service.jwt.JwtService;
import com.example.springbootbasiclogin.util.SanitizeUtil;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.data.redis.core.ReactiveRedisTemplate;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Service;
import org.springframework.web.reactive.function.BodyInserters;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.util.UriComponentsBuilder;
import reactor.core.publisher.Mono;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

/**
 * OAuth2 / OIDC federated social login with PKCE (S256), OIDC nonce verification,
 * browser cookie-bound state (Login CSRF mitigation), explicit timeouts, and active-account enforcement.
 */
@Service
@Slf4j
@RequiredArgsConstructor
public class SocialAuthService {

    private static final Pattern UUID_PATTERN = Pattern.compile("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$");
    private static final Duration OAUTH_STATE_TTL = Duration.ofMinutes(10);
    private static final Duration OAUTH_API_TIMEOUT = Duration.ofSeconds(5);
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final WebClient fusionAuthWebClient;
    private final ApplicationPropertiesConfig applicationProperties;
    private final UserRepository userRepository;
    private final AuthService authService;
    private final RoleSyncHelper roleSyncHelper;
    private final UserStubSyncHelper userStubSyncHelper;
    private final FusionAuthUserService fusionAuthUserService;
    private final ReactiveRedisTemplate<String, String> redisTemplate;
    private final ObjectMapper objectMapper;
    private final SecurityAuditService securityAuditService;

    private final Map<String, String> idpCache = new ConcurrentHashMap<>();

    public record OAuthSessionInit(
            String state,
            String codeChallenge,
            String nonce,
            String bindingToken
    ) {}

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
        if (isUuid(p)) {
            return p;
        }
        Map<String, String> idpIds = applicationProperties.getAuth().getFusionauth().getIdpIds();
        if (idpIds != null) {
            String configValue = idpIds.get(p);
            if (configValue != null && !configValue.isBlank()) {
                return configValue;
            }
        }
        return idpCache.getOrDefault(p, p);
    }

    private static boolean isUuid(String value) {
        return value != null && UUID_PATTERN.matcher(value).matches();
    }

    public Mono<String> generateAndSaveOAuthState() {
        return initiateOAuthSession(false).map(OAuthSessionInit::state);
    }

    /**
     * Generates OAuth2 state, PKCE code_verifier/code_challenge (S256), OIDC nonce, and optional browser binding token.
     */
    public Mono<OAuthSessionInit> initiateOAuthSession(boolean bindToBrowserCookie) {
        String state = UUID.randomUUID().toString();
        String codeVerifier = generateRandomUrlSafe(32);
        String codeChallenge = computePkceS256Challenge(codeVerifier);
        String nonce = generateRandomUrlSafe(24);
        String bindingToken = bindToBrowserCookie ? generateRandomUrlSafe(24) : null;

        Map<String, String> stateData = new LinkedHashMap<>();
        stateData.put("codeVerifier", codeVerifier);
        stateData.put("nonce", nonce);
        if (bindingToken != null) {
            stateData.put("bindingHash", OtpRedisServiceImpl.sha256(bindingToken));
        }

        try {
            String serialized = objectMapper.writeValueAsString(stateData);
            return redisTemplate.opsForValue()
                    .set("oauth:state:" + state, serialized, OAUTH_STATE_TTL)
                    .thenReturn(new OAuthSessionInit(state, codeChallenge, nonce, bindingToken));
        } catch (Exception e) {
            return Mono.error(new CustomException(AuthResponseCode.AUTH_000500_SERVER_ERROR, e));
        }
    }

    public String getAuthorizeUrl(String provider) {
        return getAuthorizeUrl(provider, null, null, null);
    }

    public String getAuthorizeUrl(String provider, String state) {
        return getAuthorizeUrl(provider, state, null, null);
    }

    public String getAuthorizeUrl(String provider, OAuthSessionInit init) {
        return getAuthorizeUrl(provider, init.state(), init.codeChallenge(), init.nonce());
    }

    public String getAuthorizeUrl(String provider, String state, String codeChallenge, String nonce) {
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
        if (codeChallenge != null && !codeChallenge.isBlank()) {
            builder.queryParam("code_challenge", codeChallenge);
            builder.queryParam("code_challenge_method", "S256");
        }
        if (nonce != null && !nonce.isBlank()) {
            builder.queryParam("nonce", nonce);
        }
        if (provider != null && !provider.isBlank()) {
            String idpHint = resolveIdpHint(provider);
            builder.queryParam("idp_hint", idpHint);
        }

        return builder.encode().build().toUriString();
    }

    public Mono<TokenResponse> handleCallback(String code) {
        return handleCallback(code, null, null);
    }

    public Mono<TokenResponse> handleCallback(String code, String state) {
        return handleCallback(code, state, null);
    }

    public Mono<TokenResponse> handleCallback(String code, String state, String browserBindingCookie) {
        if (code == null || code.isBlank()) {
            return Mono.error(new CustomException(AuthResponseCode.AUTH_000101_INVALID_OR_MISSING_PARAMETER));
        }
        if (state == null || state.isBlank()) {
            log.warn("OAuth2 callback rejected: missing state parameter");
            return Mono.error(new CustomException(AuthResponseCode.AUTH_000403_ACCESS_DENIED));
        }

        return redisTemplate.opsForValue().getAndDelete("oauth:state:" + state)
                .switchIfEmpty(Mono.error(new CustomException(AuthResponseCode.AUTH_000403_ACCESS_DENIED)))
                .flatMap(rawState -> {
                    String codeVerifier = null;
                    String expectedNonce = null;
                    String expectedBindingHash = null;

                    if (rawState.startsWith("{")) {
                        try {
                            JsonNode node = objectMapper.readTree(rawState);
                            codeVerifier = node.path("codeVerifier").asText(null);
                            expectedNonce = node.path("nonce").asText(null);
                            expectedBindingHash = node.path("bindingHash").asText(null);
                        } catch (Exception e) {
                            log.warn("Malformed OAuth2 state payload in Redis: {}", e.getMessage());
                            return Mono.error(new CustomException(AuthResponseCode.AUTH_000403_ACCESS_DENIED));
                        }
                    }

                    if (expectedBindingHash != null && !expectedBindingHash.isBlank()) {
                        if (browserBindingCookie == null || browserBindingCookie.isBlank()
                                || !MessageDigest.isEqual(
                                        expectedBindingHash.getBytes(StandardCharsets.UTF_8),
                                        OtpRedisServiceImpl.sha256(browserBindingCookie).getBytes(StandardCharsets.UTF_8))) {
                            log.warn("OAuth2 callback rejected: browser state binding cookie mismatch (Login CSRF attempt)");
                            return Mono.error(new CustomException(AuthResponseCode.AUTH_000403_ACCESS_DENIED));
                        }
                    }

                    return exchangeCodeAndProvision(code, codeVerifier, expectedNonce);
                });
    }

    private Mono<TokenResponse> exchangeCodeAndProvision(String code, String codeVerifier, String expectedNonce) {
        ApplicationPropertiesConfig.FusionAuthProperties config = applicationProperties.getAuth().getFusionauth();

        BodyInserters.FormInserter<String> form = BodyInserters.fromFormData("grant_type", "authorization_code")
                .with("code", code)
                .with("client_id", config.getClientId())
                .with("client_secret", config.getClientSecret())
                .with("redirect_uri", config.getRedirectUri());
        if (codeVerifier != null && !codeVerifier.isBlank()) {
            form = form.with("code_verifier", codeVerifier);
        }

        return fusionAuthWebClient.post()
                .uri("/oauth2/token")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body(form)
                .retrieve()
                .bodyToMono(new ParameterizedTypeReference<Map<String, Object>>() {})
                .timeout(OAUTH_API_TIMEOUT)
                .onErrorMap(e -> {
                    log.error("Failed to exchange authorization code with FusionAuth: {}", e.getMessage());
                    return new CustomException(AuthResponseCode.AUTH_000112_SOCIAL_AUTH_FAILED, e);
                })
                .flatMap(tokenResponse -> {
                    String accessToken = (String) tokenResponse.get("access_token");
                    String idToken = (String) tokenResponse.get("id_token");
                    if (accessToken == null || accessToken.isBlank()) {
                        log.error("FusionAuth token response missing access_token");
                        return Mono.error(new CustomException(AuthResponseCode.AUTH_000112_SOCIAL_AUTH_FAILED));
                    }
                    if (expectedNonce != null && !expectedNonce.isBlank() && idToken != null && !idToken.isBlank()) {
                        if (!verifyIdTokenNonce(idToken, expectedNonce)) {
                            log.warn("OIDC id_token nonce mismatch on social callback");
                            return Mono.error(new CustomException(AuthResponseCode.AUTH_000103_INVALID_ID_TOKEN));
                        }
                    }
                    return fetchUserInfo(accessToken);
                })
                .flatMap(this::provisionAndGenerateTokens);
    }

    private boolean verifyIdTokenNonce(String idToken, String expectedNonce) {
        try {
            String[] parts = idToken.split("\\.");
            if (parts.length < 2) {
                return false;
            }
            byte[] decoded = Base64.getUrlDecoder().decode(parts[1]);
            JsonNode payload = objectMapper.readTree(decoded);
            String tokenNonce = payload.path("nonce").asText(null);
            if (tokenNonce == null) {
                // Provider did not echo nonce; skip strict mismatch only if absent
                return true;
            }
            return MessageDigest.isEqual(
                    expectedNonce.getBytes(StandardCharsets.UTF_8),
                    tokenNonce.getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            log.warn("Failed to inspect OIDC id_token nonce: {}", e.getMessage());
            return false;
        }
    }

    private Mono<Map<String, Object>> fetchUserInfo(String accessToken) {
        return fusionAuthWebClient.get()
                .uri("/oauth2/userinfo")
                .header(HttpHeaders.AUTHORIZATION, JwtAuthenticationWebFilter.BEARER_PREFIX + accessToken)
                .retrieve()
                .bodyToMono(new ParameterizedTypeReference<Map<String, Object>>() {})
                .timeout(OAUTH_API_TIMEOUT)
                .onErrorMap(e -> {
                    log.error("Failed to fetch userinfo from FusionAuth: {}", e.getMessage());
                    return new CustomException(AuthResponseCode.AUTH_000112_SOCIAL_AUTH_FAILED, e);
                });
    }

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
        boolean isEmailVerified = Boolean.TRUE.equals(emailVerifiedObj)
                || "true".equalsIgnoreCase(String.valueOf(emailVerifiedObj));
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

    /**
     * Preserves deactivated account status — does NOT blindly reactivate suspended users on social login.
     */
    private Mono<TokenResponse> handleExistingUser(Users existingUser, String sub, List<String> fusionAuthRoles) {
        if (!existingUser.isActive()) {
            log.warn("Rejected social login for deactivated account: {}", SanitizeUtil.forLog(existingUser.getUsername()));
            return Mono.error(new CustomException(AuthResponseCode.AUTH_000401_UNAUTHORIZED));
        }
        log.info("Returning social login for existing user: {}", SanitizeUtil.forLog(existingUser.getUsername()));
        return fusionAuthUserService.evictProfileCache(sub)
                .then(roleSyncHelper.syncRoles(existingUser.getId(), fusionAuthRoles))
                .then(authService.generateTokensForUser(JwtService.resolveSubject(existingUser)))
                .flatMap(tokens -> securityAuditService.record(
                                "SOCIAL_LOGIN_SUCCESS",
                                JwtService.resolveSubject(existingUser),
                                existingUser.getUsername(),
                                "SUCCESS",
                                Map.of("newUser", false))
                        .thenReturn(tokens));
    }

    private Mono<TokenResponse> provisionNewUser(String email, String sub,
                                                 String defaultUsername, List<String> fusionAuthRoles) {
        log.info("First time social login. Provisioning thin stub for email: {}", SanitizeUtil.forLog(email));
        return userStubSyncHelper.resolveUniqueUsername(defaultUsername)
                .flatMap(uniqueUsername -> userStubSyncHelper.upsertStub(
                                sub, uniqueUsername, email, true, true, true)
                        .flatMap(savedUser -> fusionAuthUserService.evictProfileCache(sub)
                                .then(roleSyncHelper.syncRoles(savedUser.getId(), fusionAuthRoles))
                                .then(authService.generateTokensForUser(JwtService.resolveSubject(savedUser)))
                                .flatMap(tokens -> securityAuditService.record(
                                                "SOCIAL_LOGIN_SUCCESS",
                                                JwtService.resolveSubject(savedUser),
                                                savedUser.getUsername(),
                                                "SUCCESS",
                                                Map.of("newUser", true))
                                        .thenReturn(tokens))));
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

    public static String computePkceS256Challenge(String codeVerifier) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(codeVerifier.getBytes(StandardCharsets.US_ASCII));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static String generateRandomUrlSafe(int numBytes) {
        byte[] bytes = new byte[numBytes];
        SECURE_RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
