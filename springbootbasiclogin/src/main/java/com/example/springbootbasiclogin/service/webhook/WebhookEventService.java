package com.example.springbootbasiclogin.service.webhook;

import com.example.springbootbasiclogin.config.ApplicationPropertiesConfig;
import com.example.springbootbasiclogin.helper.RoleSyncHelper;
import com.example.springbootbasiclogin.helper.UserStubSyncHelper;
import com.example.springbootbasiclogin.repo.RoleRepository;
import com.example.springbootbasiclogin.repo.UserRepository;
import com.example.springbootbasiclogin.service.audit.SecurityAuditService;
import com.example.springbootbasiclogin.service.auth.TokenService;
import com.example.springbootbasiclogin.service.fusionauth.FusionAuthUserService;
import com.example.springbootbasiclogin.util.SanitizeUtil;
import com.fasterxml.jackson.databind.JsonNode;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.reactive.TransactionalOperator;
import reactor.core.publisher.Mono;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Applies verified FusionAuth webhook events to the thin PostgreSQL projection and Redis caches,
 * enforcing monotonic {@code lastUpdateInstant} ordering guards and atomic R2DBC delete transactions.
 */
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
    private final TransactionalOperator transactionalOperator;
    private final SecurityAuditService securityAuditService;

    public Mono<Void> processEvent(String eventType, JsonNode userNode, String eventId) {
        return processEvent(eventType, userNode, eventId, null);
    }

    public Mono<Void> processEvent(String eventType, JsonNode userNode, String eventId, Long eventInstantMillis) {
        if (userNode == null || userNode.isMissingNode()) {
            log.warn("Event {} missing 'user' node, skipping", SanitizeUtil.forLog(eventId));
            return Mono.empty();
        }

        String userId = userNode.path("id").asText(null);
        String email = userNode.path("email").asText(null);
        String username = userNode.path("username").asText(null);
        Long effectiveInstant = userNode.hasNonNull("lastUpdateInstant")
                ? userNode.path("lastUpdateInstant").asLong()
                : eventInstantMillis;

        if (isBlank(userId) && isBlank(email)) {
            log.warn("Event {} user has neither id nor email, skipping", SanitizeUtil.forLog(eventId));
            return Mono.empty();
        }

        return switch (eventType) {
            case "user.create", "user.create.complete",
                 "user.registration.create", "user.registration.create.complete" ->
                    handleUserCreateOrRegistration(userNode, userId, email, username, eventType, effectiveInstant);
            case "user.email.verified", "user.identity.verified" ->
                    handleUserVerified(userNode, userId, email, username, eventType, effectiveInstant);
            case "user.deactivate" ->
                    handleUserDeactivate(userId, email, username, eventType, effectiveInstant);
            case "user.delete", "user.delete.complete" ->
                    handleUserHardDelete(userId, email, username, eventType);
            case "user.reactivate" ->
                    handleUserReactivate(userId, email, username, effectiveInstant);
            case "user.update", "user.update.complete" ->
                    handleUserUpdate(userNode, userId, email, username, effectiveInstant);
            default -> {
                log.info("Ignoring unhandled webhook event type: {}", SanitizeUtil.forLog(eventType));
                yield Mono.empty();
            }
        };
    }

    private Mono<Void> handleUserCreateOrRegistration(
            JsonNode userNode, String userId, String email, String username, String eventType, Long eventInstant) {
        String effectiveUsername = !isBlank(username) ? username : email;
        boolean active = userNode.path("active").asBoolean(true);
        boolean verified = userNode.path("verified").asBoolean(false);
        List<String> targetRoles = extractRolesFromRegistrations(userNode);

        return userStubSyncHelper.upsertStub(userId, effectiveUsername, email, active, verified, true, eventInstant)
                .flatMap(savedUser -> userStubSyncHelper.ensureRoles(savedUser.getId(), targetRoles, roleSyncHelper)
                        .thenReturn(savedUser))
                .flatMap(savedUser -> fusionAuthUserService.evictProfileCache(userId));
    }

    private Mono<Void> handleUserVerified(
            JsonNode userNode, String userId, String email, String username, String eventType, Long eventInstant) {
        String effectiveUsername = !isBlank(username) ? username : email;
        boolean active = userNode.path("active").asBoolean(true);

        return userStubSyncHelper.upsertStub(userId, effectiveUsername, email, active, true, true, eventInstant)
                .flatMap(savedUser -> fusionAuthUserService.evictProfileCache(userId));
    }

    private Mono<Void> handleUserDeactivate(
            String userId, String email, String username, String eventType, Long eventInstant) {
        return userStubSyncHelper.findLocalUser(userId, email, username)
                .flatMap(user -> {
                    if (eventInstant != null && user.getLastCiamUpdateInstant() != null
                            && eventInstant < user.getLastCiamUpdateInstant()) {
                        return Mono.just(user);
                    }
                    user.setActive(false);
                    if (eventInstant != null) {
                        user.setLastCiamUpdateInstant(eventInstant);
                    }
                    return userRepository.save(user);
                })
                .flatMap(user -> fusionAuthUserService.evictProfileCache(userId)
                        .then(tokenService.revokeUserTokens(user))
                        .then(securityAuditService.record(
                                "WEBHOOK_USER_DEACTIVATED", userId, user.getUsername(), "SUCCESS", Map.of("eventType", eventType)))
                        .thenReturn(user))
                .switchIfEmpty(Mono.defer(() -> fusionAuthUserService.evictProfileCache(userId)
                        .then(tokenService.revokeUserTokens(userId))
                        .then(Mono.empty())))
                .then();
    }

    private Mono<Void> handleUserHardDelete(
            String userId, String email, String username, String eventType) {
        return userStubSyncHelper.findLocalUser(userId, email, username)
                .flatMap(user -> {
                    Mono<Void> deleteTx = transactionalOperator.transactional(
                            roleRepository.deleteByUserId(user.getId())
                                    .then(userRepository.deleteById(user.getId()))
                    );
                    return fusionAuthUserService.evictProfileCache(userId)
                            .then(tokenService.revokeUserTokens(user))
                            .then(deleteTx)
                            .then(securityAuditService.record(
                                    "WEBHOOK_USER_HARD_DELETED", userId, user.getUsername(), "SUCCESS", Map.of("eventType", eventType)))
                            .thenReturn(user);
                })
                .switchIfEmpty(Mono.defer(() -> fusionAuthUserService.evictProfileCache(userId)
                        .then(tokenService.revokeUserTokens(userId))
                        .then(Mono.empty())))
                .then();
    }

    private Mono<Void> handleUserReactivate(String userId, String email, String username, Long eventInstant) {
        return userStubSyncHelper.findLocalUser(userId, email, username)
                .flatMap(user -> {
                    if (eventInstant != null && user.getLastCiamUpdateInstant() != null
                            && eventInstant < user.getLastCiamUpdateInstant()) {
                        log.info("Ignoring stale out-of-order reactivate event for user {}", SanitizeUtil.forLog(userId));
                        return Mono.just(user);
                    }
                    user.setActive(true);
                    if (eventInstant != null) {
                        user.setLastCiamUpdateInstant(eventInstant);
                    }
                    return userRepository.save(user);
                })
                .flatMap(user -> fusionAuthUserService.evictProfileCache(userId).thenReturn(user))
                .switchIfEmpty(Mono.defer(() -> fusionAuthUserService.evictProfileCache(userId).then(Mono.empty())))
                .then();
    }

    private Mono<Void> handleUserUpdate(
            JsonNode userNode, String userId, String email, String username, Long eventInstant) {
        String effectiveUsername = !isBlank(username) ? username : email;
        boolean active = userNode.path("active").asBoolean(true);
        boolean verified = userNode.path("verified").asBoolean(false);
        boolean hasRegistrations = userNode.path("registrations").isArray();
        List<String> targetRoles = extractRolesFromRegistrations(userNode);

        return userStubSyncHelper.upsertStub(userId, effectiveUsername, email, active, verified, false, eventInstant)
                .flatMap(savedUser -> {
                    boolean stale = eventInstant != null && savedUser.getLastCiamUpdateInstant() != null
                            && eventInstant < savedUser.getLastCiamUpdateInstant();
                    if (stale) {
                        return Mono.just(savedUser);
                    }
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
