package com.example.springbootbasiclogin.service.fusionauth;

import com.example.springbootbasiclogin.config.ApplicationPropertiesConfig;
import com.example.springbootbasiclogin.constant.AuthResponseCode;
import com.example.springbootbasiclogin.dto.fusionauth.FusionAuthUserProfile;
import com.example.springbootbasiclogin.dto.user.UserProfileUpdateRequest;
import com.example.springbootbasiclogin.exception.CustomException;
import com.example.springbootbasiclogin.util.SanitizeUtil;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.ReactiveRedisTemplate;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Service;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.reactive.function.client.WebClientRequestException;
import reactor.core.publisher.Mono;
import reactor.util.retry.Retry;

import java.time.Duration;
import java.util.concurrent.TimeoutException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Reactive FusionAuth REST API client with Redis read-through profile caching.
 * Treats FusionAuth as the Source of Truth for credentials and full user profile details.
 */
@Service
@Slf4j
@RequiredArgsConstructor
public class FusionAuthUserService {

    static final String PROFILE_CACHE_PREFIX = "cache:fusionauth:user:";
    private static final Duration PROFILE_CACHE_TTL = Duration.ofMinutes(10);
    private static final Duration API_TIMEOUT = Duration.ofSeconds(5);

    private final WebClient fusionAuthWebClient;
    private final ApplicationPropertiesConfig applicationProperties;
    private final ReactiveRedisTemplate<String, String> redisTemplate;
    private final ObjectMapper objectMapper;

    /**
     * Registers a new user and application registration in FusionAuth.
     */
    public Mono<FusionAuthUserProfile> registerUser(
            String username,
            String email,
            String password,
            boolean verified,
            List<String> roles) {
        ApplicationPropertiesConfig.FusionAuthProperties config = getConfig();

        Map<String, Object> userMap = new LinkedHashMap<>();
        userMap.put("username", username);
        userMap.put("email", email);
        userMap.put("password", password);
        userMap.put("verified", verified);

        Map<String, Object> registrationMap = new LinkedHashMap<>();
        registrationMap.put("applicationId", config.getClientId());
        registrationMap.put("roles", (roles != null && !roles.isEmpty()) ? roles : List.of("USER"));

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("user", userMap);
        payload.put("registration", registrationMap);
        if (verified) {
            payload.put("skipVerification", true);
            registrationMap.put("verified", true);
        }

        return fusionAuthWebClient.post()
                .uri("/api/user/registration")
                .header(HttpHeaders.AUTHORIZATION, config.getApiKey())
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue(payload)
                .exchangeToMono(response -> handleUserResponse(response, "registerUser"))
                .timeout(API_TIMEOUT)
                .onErrorMap(this::mapTransportError)
                .flatMap(profile -> cacheProfile(profile).thenReturn(profile));
    }

    /**
     * Authenticates credentials against FusionAuth's Login API.
     */
    public Mono<FusionAuthUserProfile> authenticate(String loginId, String password) {
        ApplicationPropertiesConfig.FusionAuthProperties config = getConfig();

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("loginId", loginId);
        payload.put("password", password);
        payload.put("applicationId", config.getClientId());

        return fusionAuthWebClient.post()
                .uri("/api/login")
                .header(HttpHeaders.AUTHORIZATION, config.getApiKey())
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue(payload)
                .exchangeToMono(response -> handleLoginResponse(response, loginId))
                .timeout(API_TIMEOUT)
                .onErrorMap(this::mapTransportError)
                .flatMap(profile -> cacheProfile(profile).thenReturn(profile));
    }

    /**
     * Retrieves a user profile using Redis read-through cache, falling back to FusionAuth GET /api/user/{id}.
     */
    public Mono<FusionAuthUserProfile> getUserProfile(String fusionAuthUserId) {
        if (fusionAuthUserId == null || fusionAuthUserId.isBlank()) {
            return Mono.empty();
        }
        String cacheKey = PROFILE_CACHE_PREFIX + fusionAuthUserId;

        return readCachedProfile(cacheKey)
                .switchIfEmpty(Mono.defer(() -> fetchUserByIdFromFusionAuth(fusionAuthUserId)
                        .flatMap(profile -> cacheProfile(profile).thenReturn(profile))));
    }

    /**
     * Batch-hydrates user profiles for paginated listings: reads from Redis first, then performs a single
     * POST /api/user/search request by IDs for any cache misses.
     */
    public Mono<Map<String, FusionAuthUserProfile>> getUserProfilesBatch(Collection<String> fusionAuthUserIds) {
        if (fusionAuthUserIds == null || fusionAuthUserIds.isEmpty()) {
            return Mono.just(Map.of());
        }

        List<String> distinctIds = fusionAuthUserIds.stream()
                .filter(id -> id != null && !id.isBlank())
                .distinct()
                .toList();

        if (distinctIds.isEmpty()) {
            return Mono.just(Map.of());
        }

        List<String> keys = distinctIds.stream()
                .map(id -> PROFILE_CACHE_PREFIX + id)
                .toList();

        return redisTemplate.opsForValue().multiGet(keys)
                .onErrorReturn(List.of())
                .defaultIfEmpty(List.of())
                .flatMap(cachedValues -> {
                    Map<String, FusionAuthUserProfile> result = new LinkedHashMap<>();
                    List<String> missedIds = new ArrayList<>();

                    for (int i = 0; i < distinctIds.size(); i++) {
                        String id = distinctIds.get(i);
                        String raw = (cachedValues != null && i < cachedValues.size()) ? cachedValues.get(i) : null;
                        FusionAuthUserProfile parsed = deserializeProfile(raw);
                        if (parsed != null) {
                            result.put(id, parsed);
                        } else {
                            missedIds.add(id);
                        }
                    }

                    if (missedIds.isEmpty()) {
                        return Mono.just(result);
                    }

                    return fetchUsersByIdsFromFusionAuth(missedIds)
                            .flatMap(fetchedMap -> {
                                result.putAll(fetchedMap);
                                return Mono.whenDelayError(
                                                fetchedMap.values().stream()
                                                        .map(this::cacheProfile)
                                                        .toList())
                                        .onErrorResume(e -> Mono.empty())
                                        .thenReturn(result);
                            });
                });
    }

    /**
     * Looks up a user in FusionAuth by email or username (useful for lazy-linking pre-existing DB stubs).
     */
    public Mono<FusionAuthUserProfile> findUserByEmailOrUsername(String email, String username) {
        Mono<FusionAuthUserProfile> byEmail = (email != null && !email.isBlank())
                ? fetchUserByQueryParam("email", email)
                : Mono.empty();

        return byEmail.switchIfEmpty(Mono.defer(() ->
                (username != null && !username.isBlank())
                        ? fetchUserByQueryParam("username", username)
                        : Mono.empty()))
                .flatMap(profile -> cacheProfile(profile).thenReturn(profile));
    }

    /**
     * Updates extended profile fields directly in FusionAuth (PATCH /api/user/{id}) and refreshes cache.
     */
    public Mono<FusionAuthUserProfile> updateUserProfile(String fusionAuthUserId, UserProfileUpdateRequest request) {
        if (fusionAuthUserId == null || fusionAuthUserId.isBlank()) {
            return Mono.error(new CustomException(AuthResponseCode.AUTH_000110_USER_NOT_REGISTERED));
        }

        Map<String, Object> userMap = new LinkedHashMap<>();
        if (request.getFirstName() != null) userMap.put("firstName", request.getFirstName());
        if (request.getLastName() != null) userMap.put("lastName", request.getLastName());
        if (request.getProfilePic() != null) userMap.put("imageUrl", request.getProfilePic());

        Map<String, Object> dataMap = new LinkedHashMap<>();
        if (request.getAbout() != null) dataMap.put("about", request.getAbout());
        if (request.getJobTitle() != null) dataMap.put("jobTitle", request.getJobTitle());
        if (request.getLanguages() != null) dataMap.put("languages", request.getLanguages());
        if (request.getSkills() != null) dataMap.put("skills", request.getSkills());
        if (request.getProjectsAndExperiences() != null) {
            dataMap.put("projectsAndExperiences", request.getProjectsAndExperiences());
        }
        if (request.getAssignments() != null) dataMap.put("assignments", request.getAssignments());

        if (!dataMap.isEmpty()) {
            userMap.put("data", dataMap);
        }

        if (userMap.isEmpty()) {
            return getUserProfile(fusionAuthUserId);
        }

        return patchUser(fusionAuthUserId, Map.of("user", userMap));
    }

    /**
     * Marks a user's email as verified in FusionAuth.
     */
    public Mono<Void> verifyUserEmail(String fusionAuthUserId) {
        if (fusionAuthUserId == null || fusionAuthUserId.isBlank()) {
            return Mono.empty();
        }
        return patchUser(fusionAuthUserId, Map.of("user", Map.of("verified", true))).then();
    }

    /**
     * Self-service password change validated by FusionAuth (verifies currentPassword against CIAM).
     */
    public Mono<Void> changePassword(String loginId, String currentPassword, String newPassword) {
        ApplicationPropertiesConfig.FusionAuthProperties config = getConfig();

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("loginId", loginId);
        payload.put("currentPassword", currentPassword);
        payload.put("password", newPassword);

        return fusionAuthWebClient.post()
                .uri("/api/user/change-password")
                .header(HttpHeaders.AUTHORIZATION, config.getApiKey())
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue(payload)
                .exchangeToMono(response -> response.bodyToMono(String.class).defaultIfEmpty("")
                        .flatMap(body -> {
                            int status = response.statusCode().value();
                            if (status >= 200 && status < 300) {
                                return Mono.<Void>empty();
                            }
                            if (status == 401 || status == 404) {
                                return Mono.error(new CustomException(AuthResponseCode.AUTH_000104_INVALID_AUTHENTICATION));
                            }
                            if (status == 400) {
                                return Mono.error(mapBadRequestErrors(body, AuthResponseCode.AUTH_000104_INVALID_AUTHENTICATION));
                            }
                            return Mono.error(new CustomException(AuthResponseCode.AUTH_000113_IDP_COMMUNICATION_ERROR));
                        }))
                .timeout(API_TIMEOUT)
                .onErrorMap(this::mapTransportError);
    }

    /**
     * Admin password reset in FusionAuth (used after verifying our Redis password-reset token).
     */
    public Mono<Void> resetPassword(String fusionAuthUserId, String newPassword) {
        if (fusionAuthUserId == null || fusionAuthUserId.isBlank()) {
            return Mono.error(new CustomException(AuthResponseCode.AUTH_000110_USER_NOT_REGISTERED));
        }
        return patchUser(fusionAuthUserId, Map.of("user", Map.of("password", newPassword))).then();
    }

    /**
     * Deletes or deactivates a user in FusionAuth and evicts their Redis profile cache.
     */
    public Mono<Void> deleteUser(String fusionAuthUserId, boolean hardDelete) {
        if (fusionAuthUserId == null || fusionAuthUserId.isBlank()) {
            return Mono.empty();
        }
        ApplicationPropertiesConfig.FusionAuthProperties config = getConfig();

        return fusionAuthWebClient.delete()
                .uri(uriBuilder -> uriBuilder
                        .path("/api/user/{userId}")
                        .queryParam("hardDelete", hardDelete)
                        .build(fusionAuthUserId))
                .header(HttpHeaders.AUTHORIZATION, config.getApiKey())
                .exchangeToMono(response -> response.bodyToMono(String.class).defaultIfEmpty("")
                        .flatMap(body -> {
                            int status = response.statusCode().value();
                            if ((status >= 200 && status < 300) || status == 404) {
                                return Mono.<Void>empty();
                            }
                            log.error("FusionAuth deleteUser failed for id={} status={} body={}",
                                    SanitizeUtil.forLog(fusionAuthUserId), status, SanitizeUtil.forLog(body));
                            return Mono.error(new CustomException(AuthResponseCode.AUTH_000113_IDP_COMMUNICATION_ERROR));
                        }))
                .timeout(API_TIMEOUT)
                .onErrorMap(this::mapTransportError)
                .then(evictProfileCache(fusionAuthUserId));
    }

    /**
     * Evicts the cached FusionAuth profile from Redis (called on webhook updates/deletes).
     */
    public Mono<Void> evictProfileCache(String fusionAuthUserId) {
        if (fusionAuthUserId == null || fusionAuthUserId.isBlank()) {
            return Mono.empty();
        }
        return redisTemplate.delete(PROFILE_CACHE_PREFIX + fusionAuthUserId)
                .onErrorResume(e -> {
                    log.warn("Failed to evict FusionAuth profile cache for {}: {}",
                            SanitizeUtil.forLog(fusionAuthUserId), e.getMessage());
                    return Mono.just(0L);
                })
                .then();
    }

    /**
     * Caches a profile obtained via OAuth2 userinfo / webhook or API response.
     */
    public Mono<Void> cacheProfile(FusionAuthUserProfile profile) {
        if (profile == null || profile.getId() == null || profile.getId().isBlank()) {
            return Mono.empty();
        }
        try {
            String json = objectMapper.writeValueAsString(profile);
            return redisTemplate.opsForValue()
                    .set(PROFILE_CACHE_PREFIX + profile.getId(), json, PROFILE_CACHE_TTL)
                    .onErrorResume(e -> {
                        log.warn("Failed to cache FusionAuth profile for {}: {}",
                                SanitizeUtil.forLog(profile.getId()), e.getMessage());
                        return Mono.just(false);
                    })
                    .then();
        } catch (JsonProcessingException e) {
            log.warn("Failed to serialize FusionAuth profile for {}: {}",
                    SanitizeUtil.forLog(profile.getId()), e.getMessage());
            return Mono.empty();
        }
    }

    /**
     * Searches FusionAuth users by queryString (supports database and Elasticsearch search modes).
     */
    public Mono<List<FusionAuthUserProfile>> searchUsers(String queryString, int page, int size) {
        int limit = Math.min(Math.max(size, 1), 100);
        int startRow = Math.max(page, 0) * limit;
        String effectiveQuery = (queryString != null && !queryString.isBlank()) ? queryString.trim() : "*";

        Map<String, Object> searchPayload = new LinkedHashMap<>();
        searchPayload.put("queryString", effectiveQuery);
        searchPayload.put("startRow", startRow);
        searchPayload.put("numberOfResults", limit);
        searchPayload.put("sortFields", List.of(Map.of("name", "insertInstant", "order", "asc")));

        return executeUserSearch(searchPayload);
    }

    /**
     * Fetches a page of FusionAuth users sorted by {@code insertInstant} descending
     * (compatible with both FusionAuth database and Elasticsearch search engines).
     */
    public Mono<List<FusionAuthUserProfile>> searchUsersForReconciliation(int startRow, int numberOfResults) {
        Map<String, Object> searchPayload = new LinkedHashMap<>();
        searchPayload.put("queryString", "*");
        searchPayload.put("startRow", Math.max(startRow, 0));
        searchPayload.put("numberOfResults", Math.min(Math.max(numberOfResults, 1), 100));
        searchPayload.put("sortFields", List.of(Map.of("name", "insertInstant", "order", "desc")));

        return executeUserSearch(searchPayload);
    }

    /**
     * Maps a FusionAuth user JsonNode (API response or webhook payload) into a canonical profile.
     */
    public FusionAuthUserProfile toProfile(JsonNode userNode) {
        if (userNode == null || userNode.isMissingNode() || userNode.isNull()) {
            return null;
        }
        JsonNode dataNode = userNode.path("data");
        Long lastUpdate = userNode.hasNonNull("lastUpdateInstant") ? userNode.path("lastUpdateInstant").asLong() : null;
        return FusionAuthUserProfile.builder()
                .id(textOrNull(userNode, "id"))
                .username(textOrNull(userNode, "username"))
                .email(textOrNull(userNode, "email"))
                .firstName(textOrNull(userNode, "firstName"))
                .lastName(textOrNull(userNode, "lastName"))
                .profilePic(textOrNull(userNode, "imageUrl"))
                .about(textOrNull(dataNode, "about"))
                .jobTitle(textOrNull(dataNode, "jobTitle"))
                .languages(textOrNull(dataNode, "languages"))
                .skills(textOrNull(dataNode, "skills"))
                .projectsAndExperiences(textOrNull(dataNode, "projectsAndExperiences"))
                .assignments(textOrNull(dataNode, "assignments"))
                .active(userNode.path("active").asBoolean(true))
                .verified(userNode.path("verified").asBoolean(false))
                .lastUpdateInstant(lastUpdate)
                .roles(extractRoles(userNode))
                .build();
    }

    private Mono<List<FusionAuthUserProfile>> executeUserSearch(Map<String, Object> searchPayload) {
        ApplicationPropertiesConfig.FusionAuthProperties config = getConfig();
        Map<String, Object> bodyPayload = Map.of("search", searchPayload);

        return fusionAuthWebClient.post()
                .uri("/api/user/search")
                .header(HttpHeaders.AUTHORIZATION, config.getApiKey())
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue(bodyPayload)
                .exchangeToMono(response -> response.bodyToMono(String.class).defaultIfEmpty("")
                        .flatMap(body -> {
                            int status = response.statusCode().value();
                            if (status >= 200 && status < 300) {
                                return Mono.just(parseSearchUsersList(body));
                            }
                            if (status >= 500) {
                                return Mono.error(new CustomException(AuthResponseCode.AUTH_000113_IDP_COMMUNICATION_ERROR));
                            }
                            log.warn("FusionAuth user search returned status={} body={}", status, SanitizeUtil.forLog(body));
                            return Mono.just(List.<FusionAuthUserProfile>of());
                        }))
                .timeout(API_TIMEOUT)
                .retryWhen(transientRetrySpec())
                .onErrorMap(this::mapTransportError);
    }

    private List<FusionAuthUserProfile> parseSearchUsersList(String body) {
        List<FusionAuthUserProfile> list = new ArrayList<>();
        try {
            JsonNode root = objectMapper.readTree(body);
            JsonNode usersNode = root.path("users");
            if (usersNode.isArray()) {
                for (JsonNode userNode : usersNode) {
                    FusionAuthUserProfile profile = toProfile(userNode);
                    if (profile != null && profile.getId() != null) {
                        list.add(profile);
                    }
                }
            }
        } catch (JsonProcessingException e) {
            log.warn("Failed to parse FusionAuth search response: {}", e.getMessage());
        }
        return list;
    }

    private Mono<FusionAuthUserProfile> patchUser(String fusionAuthUserId, Map<String, Object> payload) {
        ApplicationPropertiesConfig.FusionAuthProperties config = getConfig();

        return fusionAuthWebClient.patch()
                .uri("/api/user/{userId}", fusionAuthUserId)
                .header(HttpHeaders.AUTHORIZATION, config.getApiKey())
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue(payload)
                .exchangeToMono(response -> handleUserResponse(response, "patchUser"))
                .timeout(API_TIMEOUT)
                .onErrorMap(this::mapTransportError)
                .flatMap(profile -> cacheProfile(profile).thenReturn(profile));
    }

    private Mono<FusionAuthUserProfile> fetchUserByIdFromFusionAuth(String fusionAuthUserId) {
        ApplicationPropertiesConfig.FusionAuthProperties config = getConfig();

        return fusionAuthWebClient.get()
                .uri("/api/user/{userId}", fusionAuthUserId)
                .header(HttpHeaders.AUTHORIZATION, config.getApiKey())
                .exchangeToMono(response -> response.bodyToMono(String.class).defaultIfEmpty("")
                        .flatMap(body -> {
                            int status = response.statusCode().value();
                            if (status >= 200 && status < 300) {
                                return Mono.justOrEmpty(parseUserWrapper(body));
                            }
                            if (status == 404) {
                                return Mono.empty();
                            }
                            log.error("FusionAuth getUserById failed for id={} status={} body={}",
                                    SanitizeUtil.forLog(fusionAuthUserId), status, SanitizeUtil.forLog(body));
                            return Mono.error(new CustomException(AuthResponseCode.AUTH_000113_IDP_COMMUNICATION_ERROR));
                        }))
                .timeout(API_TIMEOUT)
                .retryWhen(transientRetrySpec())
                .onErrorMap(this::mapTransportError);
    }

    private Mono<FusionAuthUserProfile> fetchUserByQueryParam(String paramName, String paramValue) {
        ApplicationPropertiesConfig.FusionAuthProperties config = getConfig();

        return fusionAuthWebClient.get()
                .uri(uriBuilder -> uriBuilder
                        .path("/api/user")
                        .queryParam(paramName, paramValue)
                        .build())
                .header(HttpHeaders.AUTHORIZATION, config.getApiKey())
                .exchangeToMono(response -> response.bodyToMono(String.class).defaultIfEmpty("")
                        .flatMap(body -> {
                            int status = response.statusCode().value();
                            if (status >= 200 && status < 300) {
                                return Mono.justOrEmpty(parseUserWrapper(body));
                            }
                            if (status == 404) {
                                return Mono.empty();
                            }
                            if (status >= 500) {
                                return Mono.error(new CustomException(AuthResponseCode.AUTH_000113_IDP_COMMUNICATION_ERROR));
                            }
                            log.warn("FusionAuth lookup by {} returned status {}", paramName, status);
                            return Mono.empty();
                        }))
                .timeout(API_TIMEOUT)
                .retryWhen(transientRetrySpec())
                .onErrorResume(e -> {
                    log.warn("FusionAuth lookup by {} failed: {}", paramName, e.getMessage());
                    return Mono.empty();
                });
    }

    private Mono<Map<String, FusionAuthUserProfile>> fetchUsersByIdsFromFusionAuth(List<String> ids) {
        ApplicationPropertiesConfig.FusionAuthProperties config = getConfig();
        Map<String, Object> bodyPayload = Map.of("search", Map.of("ids", ids));

        return fusionAuthWebClient.post()
                .uri("/api/user/search")
                .header(HttpHeaders.AUTHORIZATION, config.getApiKey())
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue(bodyPayload)
                .exchangeToMono(response -> response.bodyToMono(String.class).defaultIfEmpty("")
                        .flatMap(body -> {
                            int status = response.statusCode().value();
                            if (status >= 200 && status < 300) {
                                Map<String, FusionAuthUserProfile> profiles = new LinkedHashMap<>();
                                for (FusionAuthUserProfile profile : parseSearchUsersList(body)) {
                                    profiles.put(profile.getId(), profile);
                                }
                                return Mono.just(profiles);
                            }
                            if (status >= 500) {
                                return Mono.error(new CustomException(AuthResponseCode.AUTH_000113_IDP_COMMUNICATION_ERROR));
                            }
                            log.warn("FusionAuth batch user search failed with status={}", status);
                            return Mono.just(Map.<String, FusionAuthUserProfile>of());
                        }))
                .timeout(API_TIMEOUT)
                .retryWhen(transientRetrySpec())
                .onErrorResume(e -> {
                    log.warn("FusionAuth batch user search error: {}", e.getMessage());
                    return Mono.just(Map.of());
                });
    }

    private Retry transientRetrySpec() {
        return Retry.backoff(2, Duration.ofMillis(200))
                .filter(this::isTransientIdpError);
    }

    private boolean isTransientIdpError(Throwable error) {
        if (error instanceof WebClientRequestException || error instanceof TimeoutException) {
            return true;
        }
        return error instanceof CustomException ce
                && ce.getAuthResponseCode() == AuthResponseCode.AUTH_000113_IDP_COMMUNICATION_ERROR;
    }

    private Mono<FusionAuthUserProfile> handleUserResponse(ClientResponse response, String operation) {
        return response.bodyToMono(String.class).defaultIfEmpty("")
                .flatMap(body -> {
                    int status = response.statusCode().value();
                    if (status >= 200 && status < 300) {
                        FusionAuthUserProfile profile = parseUserWrapper(body);
                        if (profile == null || profile.getId() == null) {
                            return Mono.error(new CustomException(AuthResponseCode.AUTH_000113_IDP_COMMUNICATION_ERROR));
                        }
                        return Mono.just(profile);
                    }
                    if (status == 404) {
                        return Mono.error(new CustomException(AuthResponseCode.AUTH_000404_NOT_FOUND));
                    }
                    if (status == 400) {
                        return Mono.error(mapBadRequestErrors(body, AuthResponseCode.AUTH_000101_INVALID_OR_MISSING_PARAMETER));
                    }
                    log.error("FusionAuth {} failed with status={} body={}", operation, status, SanitizeUtil.forLog(body));
                    return Mono.error(new CustomException(AuthResponseCode.AUTH_000113_IDP_COMMUNICATION_ERROR));
                });
    }

    private Mono<FusionAuthUserProfile> handleLoginResponse(ClientResponse response, String loginId) {
        return response.bodyToMono(String.class).defaultIfEmpty("")
                .flatMap(body -> {
                    int status = response.statusCode().value();
                    if (status == 200) {
                        FusionAuthUserProfile profile = parseUserWrapper(body);
                        if (profile == null || profile.getId() == null) {
                            return Mono.error(new CustomException(AuthResponseCode.AUTH_000113_IDP_COMMUNICATION_ERROR));
                        }
                        return Mono.just(profile);
                    }
                    if (status == 212) {
                        log.warn("FusionAuth login rejected: email not verified for {}", SanitizeUtil.forLog(loginId));
                        return Mono.error(new CustomException(AuthResponseCode.AUTH_000202_INVALID_VERIFICATION_LINK));
                    }
                    if (status == 401 || status == 404) {
                        return Mono.error(new CustomException(AuthResponseCode.AUTH_000104_INVALID_AUTHENTICATION));
                    }
                    if (status == 423 || status == 403 || status == 409) {
                        return Mono.error(new CustomException(AuthResponseCode.AUTH_000403_ACCESS_DENIED));
                    }
                    if (status >= 200 && status < 300) {
                        log.warn("FusionAuth login returned action status {} for {}", status, SanitizeUtil.forLog(loginId));
                        return Mono.error(new CustomException(AuthResponseCode.AUTH_000403_ACCESS_DENIED));
                    }
                    if (status == 400) {
                        return Mono.error(new CustomException(AuthResponseCode.AUTH_000101_INVALID_OR_MISSING_PARAMETER));
                    }
                    log.error("FusionAuth login failed for {} with status={} body={}",
                            SanitizeUtil.forLog(loginId), status, SanitizeUtil.forLog(body));
                    return Mono.error(new CustomException(AuthResponseCode.AUTH_000113_IDP_COMMUNICATION_ERROR));
                });
    }

    private FusionAuthUserProfile parseUserWrapper(String body) {
        if (body == null || body.isBlank()) {
            return null;
        }
        try {
            JsonNode root = objectMapper.readTree(body);
            JsonNode userNode = root.has("user") ? root.path("user") : root;
            return toProfile(userNode);
        } catch (JsonProcessingException e) {
            log.error("Failed to parse FusionAuth user response: {}", e.getMessage());
            return null;
        }
    }

    private CustomException mapBadRequestErrors(String body, AuthResponseCode defaultCode) {
        if (body == null || body.isBlank()) {
            return new CustomException(defaultCode);
        }
        try {
            JsonNode root = objectMapper.readTree(body);
            JsonNode fieldErrors = root.path("fieldErrors");
            if (fieldErrors.isObject()) {
                if (fieldErrors.has("user.email") && containsDuplicateCode(fieldErrors.path("user.email"))) {
                    return new CustomException(AuthResponseCode.AUTH_000107_EMAIL_REGISTERED_BEFORE);
                }
                if (fieldErrors.has("user.username") && containsDuplicateCode(fieldErrors.path("user.username"))) {
                    return new CustomException(AuthResponseCode.AUTH_000109_USER_IS_REGISTERED);
                }
                if (fieldErrors.has("currentPassword")) {
                    return new CustomException(AuthResponseCode.AUTH_000104_INVALID_AUTHENTICATION);
                }
                if (fieldErrors.has("user.password") || fieldErrors.has("password")) {
                    return new CustomException(AuthResponseCode.AUTH_000102_PASSWORD_POLICY_VIOLATION);
                }
            }
        } catch (JsonProcessingException e) {
            log.warn("Failed to parse FusionAuth error payload: {}", e.getMessage());
        }
        return new CustomException(defaultCode);
    }

    private boolean containsDuplicateCode(JsonNode errorList) {
        if (!errorList.isArray()) {
            return false;
        }
        for (JsonNode err : errorList) {
            String code = err.path("code").asText("");
            if (code.contains("duplicate")) {
                return true;
            }
        }
        return false;
    }

    private Throwable mapTransportError(Throwable error) {
        if (error instanceof CustomException) {
            return error;
        }
        log.error("FusionAuth communication error: {}", error.getMessage());
        return new CustomException(AuthResponseCode.AUTH_000113_IDP_COMMUNICATION_ERROR, error);
    }

    private Mono<FusionAuthUserProfile> readCachedProfile(String cacheKey) {
        return redisTemplate.opsForValue().get(cacheKey)
                .mapNotNull(this::deserializeProfile)
                .onErrorResume(e -> {
                    log.warn("Failed to read FusionAuth profile cache {}: {}",
                            SanitizeUtil.forLog(cacheKey), SanitizeUtil.forLog(e.getMessage()));
                    return Mono.empty();
                });
    }

    private FusionAuthUserProfile deserializeProfile(String json) {
        if (json == null || json.isBlank()) {
            return null;
        }
        try {
            return objectMapper.readValue(json, FusionAuthUserProfile.class);
        } catch (JsonProcessingException e) {
            log.warn("Failed to deserialize cached FusionAuth profile: {}", e.getMessage());
            return null;
        }
    }

    private List<String> extractRoles(JsonNode userNode) {
        String targetAppId = getConfig().getClientId();
        Set<String> appRoles = new LinkedHashSet<>();
        Set<String> fallbackRoles = new LinkedHashSet<>();

        JsonNode registrationsNode = userNode.path("registrations");
        if (registrationsNode.isArray()) {
            for (JsonNode reg : registrationsNode) {
                String regAppId = reg.path("applicationId").asText(null);
                JsonNode rolesNode = reg.path("roles");
                if (rolesNode.isArray()) {
                    for (JsonNode r : rolesNode) {
                        String role = r.asText(null);
                        if (role != null && !role.isBlank()) {
                            fallbackRoles.add(role);
                            if (Objects.equals(targetAppId, regAppId)) {
                                appRoles.add(role);
                            }
                        }
                    }
                }
            }
        }
        return new ArrayList<>(appRoles.isEmpty() ? fallbackRoles : appRoles);
    }

    private static String textOrNull(JsonNode node, String field) {
        if (node == null || node.isMissingNode() || node.isNull()) {
            return null;
        }
        JsonNode valueNode = node.path(field);
        if (valueNode.isMissingNode() || valueNode.isNull()) {
            return null;
        }
        String text = valueNode.asText();
        return text.isBlank() ? null : text;
    }

    private ApplicationPropertiesConfig.FusionAuthProperties getConfig() {
        return applicationProperties.getAuth().getFusionauth();
    }
}
