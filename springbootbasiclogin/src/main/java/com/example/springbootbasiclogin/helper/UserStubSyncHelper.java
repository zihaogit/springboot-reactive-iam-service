package com.example.springbootbasiclogin.helper;

import com.example.springbootbasiclogin.entity.Roles;
import com.example.springbootbasiclogin.entity.Users;
import com.example.springbootbasiclogin.repo.RoleRepository;
import com.example.springbootbasiclogin.repo.UserRepository;
import com.example.springbootbasiclogin.util.SanitizeUtil;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

import java.util.List;
import java.util.Objects;
import java.util.UUID;

/**
 * Shared helper for upserting and linking the thin PostgreSQL {@link Users} stub
 * keyed by {@code fusionauth_user_id}, safely handling concurrent webhook races.
 */
@Component
@Slf4j
@RequiredArgsConstructor
public class UserStubSyncHelper {

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;

    /**
     * Finds a local user by immutable FusionAuth UUID first, falling back to unlinked email or username.
     */
    public Mono<Users> findLocalUser(String fusionAuthUserId, String email, String username) {
        Mono<Users> byId = hasText(fusionAuthUserId)
                ? userRepository.findByFusionAuthUserId(fusionAuthUserId)
                : Mono.empty();

        return byId
                .switchIfEmpty(Mono.defer(() -> findUnlinkedByEmail(fusionAuthUserId, email)))
                .switchIfEmpty(Mono.defer(() -> findUnlinkedByUsername(fusionAuthUserId, username)));
    }

    public Mono<Users> upsertStub(
            String fusionAuthUserId,
            String username,
            String email,
            boolean active,
            boolean verified,
            boolean preserveExistingVerified) {
        return upsertStub(fusionAuthUserId, username, email, active, verified, preserveExistingVerified, null);
    }

    /**
     * Upserts the thin PostgreSQL user stub with optional monotonic {@code eventUpdateInstant} ordering guard.
     * If a newer CIAM update instant has already been applied, stale out-of-order updates are safely ignored.
     */
    public Mono<Users> upsertStub(
            String fusionAuthUserId,
            String username,
            String email,
            boolean active,
            boolean verified,
            boolean preserveExistingVerified,
            Long eventUpdateInstant) {
        return findLocalUser(fusionAuthUserId, email, username)
                .flatMap(existing -> updateStubIfChanged(
                        existing, fusionAuthUserId, username, email, active, verified, preserveExistingVerified, eventUpdateInstant))
                .switchIfEmpty(Mono.defer(() -> insertStubWithRaceRecovery(
                        fusionAuthUserId, username, email, active, verified, preserveExistingVerified, eventUpdateInstant)));
    }

    /**
     * Ensures the user has at least the default USER role when no roles exist yet, or syncs CIAM roles when provided.
     */
    public Mono<Void> ensureRoles(int userId, List<String> ciamRoles, RoleSyncHelper roleSyncHelper) {
        if (ciamRoles != null && !ciamRoles.isEmpty()) {
            return roleSyncHelper.syncRoles(userId, ciamRoles);
        }
        return roleRepository.findByUserId(userId)
                .hasElements()
                .flatMap(hasAny -> {
                    if (Boolean.TRUE.equals(hasAny)) {
                        return Mono.empty();
                    }
                    Roles role = new Roles();
                    role.setUserId(userId);
                    role.setRole("USER");
                    return roleRepository.save(role).then();
                });
    }

    public Mono<String> resolveUniqueUsername(String baseUsername) {
        return userRepository.findByUsername(baseUsername)
                .flatMap(existing -> {
                    String candidate = baseUsername + "_" + UUID.randomUUID().toString().substring(0, 4);
                    return resolveUniqueUsername(candidate);
                })
                .switchIfEmpty(Mono.just(baseUsername));
    }

    private Mono<Users> findUnlinkedByEmail(String targetFusionAuthId, String email) {
        if (!hasText(email)) {
            return Mono.empty();
        }
        return userRepository.findByEmail(email)
                .filter(existing -> !hasText(existing.getFusionAuthUserId())
                        || Objects.equals(existing.getFusionAuthUserId(), targetFusionAuthId));
    }

    private Mono<Users> findUnlinkedByUsername(String targetFusionAuthId, String username) {
        if (!hasText(username)) {
            return Mono.empty();
        }
        return userRepository.findByUsername(username)
                .filter(existing -> !hasText(existing.getFusionAuthUserId())
                        || Objects.equals(existing.getFusionAuthUserId(), targetFusionAuthId));
    }

    private Mono<Users> updateStubIfChanged(
            Users existing,
            String fusionAuthUserId,
            String username,
            String email,
            boolean active,
            boolean verified,
            boolean preserveExistingVerified,
            Long eventUpdateInstant) {
        if (eventUpdateInstant != null
                && existing.getLastCiamUpdateInstant() != null
                && eventUpdateInstant < existing.getLastCiamUpdateInstant()) {
            log.info("Ignoring stale out-of-order CIAM update for userId={} (eventInstant={} < localInstant={})",
                    existing.getId(), eventUpdateInstant, existing.getLastCiamUpdateInstant());
            return Mono.just(existing);
        }

        boolean changed = false;

        if (hasText(fusionAuthUserId) && !Objects.equals(fusionAuthUserId, existing.getFusionAuthUserId())) {
            existing.setFusionAuthUserId(fusionAuthUserId);
            changed = true;
        }
        if (hasText(username) && !Objects.equals(username, existing.getUsername())) {
            existing.setUsername(username);
            changed = true;
        }
        if (hasText(email) && !Objects.equals(email, existing.getEmail())) {
            existing.setEmail(email);
            changed = true;
        }
        if (existing.isActive() != active) {
            existing.setActive(active);
            changed = true;
        }
        boolean targetVerified = preserveExistingVerified ? (existing.isVerified() || verified) : verified;
        if (existing.isVerified() != targetVerified) {
            existing.setVerified(targetVerified);
            changed = true;
        }
        if (eventUpdateInstant != null && !Objects.equals(eventUpdateInstant, existing.getLastCiamUpdateInstant())) {
            existing.setLastCiamUpdateInstant(eventUpdateInstant);
            changed = true;
        }

        return changed ? userRepository.save(existing) : Mono.just(existing);
    }

    private Mono<Users> insertStubWithRaceRecovery(
            String fusionAuthUserId,
            String username,
            String email,
            boolean active,
            boolean verified,
            boolean preserveExistingVerified,
            Long eventUpdateInstant) {
        Users newUser = new Users();
        newUser.setFusionAuthUserId(fusionAuthUserId);
        newUser.setUsername(username);
        newUser.setEmail(email);
        newUser.setActive(active);
        newUser.setVerified(verified);
        newUser.setLastCiamUpdateInstant(eventUpdateInstant);

        return userRepository.save(newUser)
                .onErrorResume(DataIntegrityViolationException.class, ex -> {
                    log.debug("Concurrent stub insert detected for fusionAuthUserId={}, recovering via lookup",
                            SanitizeUtil.forLog(fusionAuthUserId));
                    return findLocalUser(fusionAuthUserId, email, username)
                            .switchIfEmpty(Mono.error(ex))
                            .flatMap(existing -> updateStubIfChanged(
                                    existing, fusionAuthUserId, username, email, active, verified, preserveExistingVerified, eventUpdateInstant));
                });
    }

    private static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }
}
