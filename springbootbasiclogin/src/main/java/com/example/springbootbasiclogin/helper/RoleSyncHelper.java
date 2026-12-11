package com.example.springbootbasiclogin.helper;

import com.example.springbootbasiclogin.entity.Roles;
import com.example.springbootbasiclogin.repo.RoleRepository;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

import java.util.List;

/**
 * Shared helper for synchronizing user roles from external identity providers.
 * Used by both SocialAuthService and FusionAuthWebhookController.
 */
@Component
public class RoleSyncHelper {

    private final RoleRepository roleRepository;

    public RoleSyncHelper(RoleRepository roleRepository) {
        this.roleRepository = roleRepository;
    }

    /**
     * Reconciles the user's local role projection to match FusionAuth's authoritative roles.
     * Adds missing roles and removes roles that were revoked in FusionAuth.
     */
    public Mono<Void> syncRoles(int userId, List<String> targetRoles) {
        List<String> effectiveRoles = (targetRoles != null && !targetRoles.isEmpty())
                ? targetRoles.stream()
                        .filter(r -> r != null && !r.isBlank())
                        .distinct()
                        .toList()
                : List.of("USER");

        return roleRepository.findByUserId(userId)
                .collectList()
                .flatMap(existingRoleEntities -> {
                    List<String> existingNames = existingRoleEntities.stream()
                            .map(Roles::getRole)
                            .toList();

                    List<Roles> toRemove = existingRoleEntities.stream()
                            .filter(r -> !effectiveRoles.contains(r.getRole()))
                            .toList();

                    List<Roles> toAdd = effectiveRoles.stream()
                            .filter(r -> !existingNames.contains(r))
                            .map(r -> {
                                Roles role = new Roles();
                                role.setUserId(userId);
                                role.setRole(r);
                                return role;
                            })
                            .toList();

                    Mono<Void> deleteMono = toRemove.isEmpty()
                            ? Mono.empty()
                            : roleRepository.deleteAll(toRemove);
                    Mono<Void> saveMono = toAdd.isEmpty()
                            ? Mono.empty()
                            : roleRepository.saveAll(toAdd).then();

                    return deleteMono.then(saveMono);
                });
    }
}
