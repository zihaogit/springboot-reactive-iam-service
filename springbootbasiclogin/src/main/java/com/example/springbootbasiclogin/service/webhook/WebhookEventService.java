package com.example.springbootbasiclogin.service.webhook;

import com.example.springbootbasiclogin.config.ApplicationPropertiesConfig;
import com.example.springbootbasiclogin.helper.RoleSyncHelper;
import com.example.springbootbasiclogin.helper.UserStubSyncHelper;
import com.example.springbootbasiclogin.repo.RoleRepository;
import com.example.springbootbasiclogin.repo.UserRepository;
import com.example.springbootbasiclogin.service.auth.TokenService;
import com.example.springbootbasiclogin.service.fusionauth.FusionAuthUserService;
import com.example.springbootbasiclogin.util.SanitizeUtil;
import com.fasterxml.jackson.databind.JsonNode;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

@Service
@Slf4j
@RequiredArgsConstructor
public class WebhookEventService {

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final RoleSyncHelper roleSyncHelper;
    private final UserStubSyncHelper userStubSyncHelper;
    private final FusionAuthUserService fusionAuthUserService;
    private final TokenService tokenService;
    private final ApplicationPropertiesConfig applicationProperties;

    /**
     * Routes the webhook event to the appropriate handler based on event type.
     */
    public Mono<Void> processEvent(String eventType, JsonNode userNode, String eventId) {
        if (userNode == null || userNode.isMissingNode()) {
            log.warn("Event {} missing 'user' node, skipping", SanitizeUtil.forLog(eventId));
            return Mono.empty();
        }

        String userId = userNode.path("id").asText(null);
        String email = userNode.path("email").asText(null);
        String username = userNode.path("username").asText(null);

        if (isBlank(userId) && isBlank(email)) {
            log.warn("Event {} user has neither id nor email, skipping", SanitizeUtil.forLog(eventId));
            return Mono.empty();
        }

        return switch (eventType) {
            case "user.create", "user.create.complete",
                 "user.registration.create", "user.registration.create.complete" ->
                    handleUserCreateOrRegistration(userNode, userId, email, username, eventType);
            case "user.email.verified", "user.identity.verified" ->
                    handleUserVerified(userNode, userId, email, username, eventType);
            case "user.deactivate" ->
                    handleUserDeactivate(userId, email, username, eventType);
            case "user.delete", "user.delete.complete" ->
                    handleUserHardDelete(userId, email, username, eventType);
            case "user.reactivate" ->
                    handleUserReactivate(userId, email, username);
            case "user.update", "user.update.complete" ->
                    handleUserUpdate(userNode, userId, email, username);
            default -> {
                log.info("Ignoring unhandled webhook event type: {}", SanitizeUtil.forLog(eventType));
                yield Mono.empty();
            }
        };
    }

    /**
     * Handles user.create and user.registration.create events by upserting the thin local DB stub
     * and syncing roles, while invalidating any stale cached profile.
     */
    private Mono<Void> handleUserCreateOrRegistration(
            JsonNode userNode, String userId, String email, String username, String eventType) {
        log.info("Processing {} for user id: {}, email: {}",
                SanitizeUtil.forLog(eventType), SanitizeUtil.forLog(userId), SanitizeUtil.forLog(email));
        String effectiveUsername = !isBlank(username) ? username : email;
        boolean active = userNode.path("active").asBoolean(true);
        boolean verified = userNode.path("verified").asBoolean(false);
        List<String> targetRoles = extractRolesFromRegistrations(userNode);

        return userStubSyncHelper.upsertStub(userId, effectiveUsername, email, active, verified, true)
                .flatMap(savedUser -> userStubSyncHelper.ensureRoles(savedUser.getId(), targetRoles, roleSyncHelper)
                        .thenReturn(savedUser))
                .flatMap(savedUser -> fusionAuthUserService.evictProfileCache(userId))
                .doOnSuccess(v -> log.info("Thin stub synced via {} webhook for userId={}",
                        SanitizeUtil.forLog(eventType), SanitizeUtil.forLog(userId)));
    }

    /**
     * Handles user.email.verified / user.identity.verified events.
     */
    private Mono<Void> handleUserVerified(
            JsonNode userNode, String userId, String email, String username, String eventType) {
        log.info("Processing {} for user id: {}, email: {}",
                SanitizeUtil.forLog(eventType), SanitizeUtil.forLog(userId), SanitizeUtil.forLog(email));
        String effectiveUsername = !isBlank(username) ? username : email;
        boolean active = userNode.path("active").asBoolean(true);

        return userStubSyncHelper.upsertStub(userId, effectiveUsername, email, active, true, true)
                .flatMap(savedUser -> fusionAuthUserService.evictProfileCache(userId));
    }

    /**
     * Handles user.deactivate events (reversible soft-disable): sets active=false,
     * evicts profile cache, and revokes active JWTs by immutable FusionAuth user ID.
     */
    private Mono<Void> handleUserDeactivate(
            String userId, String email, String username, String eventType) {
        log.info("Processing {} for user id: {}, email: {}",
                SanitizeUtil.forLog(eventType), SanitizeUtil.forLog(userId), SanitizeUtil.forLog(email));
        return userStubSyncHelper.findLocalUser(userId, email, username)
                .flatMap(user -> {
                    user.setActive(false);
                    return userRepository.save(user);
                })
                .flatMap(user -> fusionAuthUserService.evictProfileCache(userId)
                        .then(tokenService.revokeUserTokens(user))
                        .thenReturn(user))
                .doOnSuccess(user -> {
                    if (user != null) {
                        log.info("User {} deactivated and tokens revoked via {} webhook",
                                SanitizeUtil.forLog(user.getUsername()), SanitizeUtil.forLog(eventType));
                    }
                })
                .switchIfEmpty(Mono.defer(() -> {
                    log.info("User (id: {}, email: {}) not found in local DB for {} event, evicting cache/tokens only",
                            SanitizeUtil.forLog(userId), SanitizeUtil.forLog(email), SanitizeUtil.forLog(eventType));
                    return fusionAuthUserService.evictProfileCache(userId)
                            .then(tokenService.revokeUserTokens(userId))
                            .then(Mono.empty());
                }))
                .then();
    }

    /**
     * Handles user.delete and user.delete.complete events (hard delete in FusionAuth):
     * removes the local DB stub and roles to avoid lingering PII, evicts cache, and revokes tokens.
     */
    private Mono<Void> handleUserHardDelete(
            String userId, String email, String username, String eventType) {
        log.info("Processing {} for user id: {}, email: {}",
                SanitizeUtil.forLog(eventType), SanitizeUtil.forLog(userId), SanitizeUtil.forLog(email));
        return userStubSyncHelper.findLocalUser(userId, email, username)
                .flatMap(user -> fusionAuthUserService.evictProfileCache(userId)
                        .then(tokenService.revokeUserTokens(user))
                        .then(roleRepository.deleteByUserId(user.getId()))
                        .then(userRepository.deleteById(user.getId()))
                        .thenReturn(user))
                .doOnSuccess(user -> {
                    if (user != null) {
                        log.info("User {} hard-deleted from local DB via {} webhook",
                                SanitizeUtil.forLog(user.getUsername()), SanitizeUtil.forLog(eventType));
                    }
                })
                .switchIfEmpty(Mono.defer(() -> fusionAuthUserService.evictProfileCache(userId)
                        .then(tokenService.revokeUserTokens(userId))
                        .then(Mono.empty())))
                .then();
    }

    /**
     * Handles user.reactivate events by setting active=true and evicting cached profile.
     */
    private Mono<Void> handleUserReactivate(String userId, String email, String username) {
        log.info("Processing user.reactivate for user id: {}, email: {}",
                SanitizeUtil.forLog(userId), SanitizeUtil.forLog(email));
        return userStubSyncHelper.findLocalUser(userId, email, username)
                .flatMap(user -> {
                    user.setActive(true);
                    return userRepository.save(user);
                })
                .flatMap(user -> fusionAuthUserService.evictProfileCache(userId).thenReturn(user))
                .doOnSuccess(user -> {
                    if (user != null) {
                        log.info("User {} reactivated via webhook", SanitizeUtil.forLog(user.getUsername()));
                    }
                })
                .switchIfEmpty(Mono.defer(() -> {
                    log.info("User (id: {}, email: {}) not found in local DB for reactivate event, evicting cache only",
                            SanitizeUtil.forLog(userId), SanitizeUtil.forLog(email));
                    return fusionAuthUserService.evictProfileCache(userId).then(Mono.empty());
                }))
                .then();
    }

    /**
     * Handles user.update events.
     * Syncs only the minimal local DB projection (username, email, active, verified, roles)
     * and evicts the Redis profile cache so extended profile changes are fetched fresh from FusionAuth.
     */
    private Mono<Void> handleUserUpdate(JsonNode userNode, String userId, String email, String username) {
        log.info("Processing user.update for user id: {}, email: {}",
                SanitizeUtil.forLog(userId), SanitizeUtil.forLog(email));
        String effectiveUsername = !isBlank(username) ? username : email;
        boolean active = userNode.path("active").asBoolean(true);
        boolean verified = userNode.path("verified").asBoolean(false);
        boolean hasRegistrations = userNode.path("registrations").isArray();
        List<String> targetRoles = extractRolesFromRegistrations(userNode);

        return userStubSyncHelper.upsertStub(userId, effectiveUsername, email, active, verified, false)
                .flatMap(savedUser -> {
                    Mono<Void> roleSync = hasRegistrations
                            ? roleSyncHelper.syncRoles(savedUser.getId(), targetRoles)
                            : Mono.empty();
                    Mono<Void> tokenRevocation = !active
                            ? tokenService.revokeUserTokens(savedUser)
                            : Mono.empty();
                    return roleSync
                            .then(tokenRevocation)
                            .then(fusionAuthUserService.evictProfileCache(userId))
                            .thenReturn(savedUser);
                })
                .doOnSuccess(user -> {
                    if (user != null) {
                        log.info("User {} thin stub updated and profile cache evicted via webhook",
                                SanitizeUtil.forLog(user.getUsername()));
                    }
                })
                .then();
    }

    private List<String> extractRolesFromRegistrations(JsonNode userNode) {
        String targetAppId = applicationProperties.getAuth().getFusionauth().getClientId();
        List<String> appRoles = new ArrayList<>();
        List<String> fallbackRoles = new ArrayList<>();

        JsonNode registrationsNode = userNode.path("registrations");
        if (registrationsNode.isArray()) {
            for (JsonNode reg : registrationsNode) {
                String regAppId = reg.path("applicationId").asText(null);
                JsonNode rolesNode = reg.path("roles");
                if (rolesNode.isArray()) {
                    for (JsonNode r : rolesNode) {
                        String role = r.asText(null);
                        if (!isBlank(role)) {
                            if (!fallbackRoles.contains(role)) {
                                fallbackRoles.add(role);
                            }
                            if (Objects.equals(targetAppId, regAppId) && !appRoles.contains(role)) {
                                appRoles.add(role);
                            }
                        }
                    }
                }
            }
        }
        return appRoles.isEmpty() ? fallbackRoles : appRoles;
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }
}
