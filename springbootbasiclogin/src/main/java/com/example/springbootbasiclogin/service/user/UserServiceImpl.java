package com.example.springbootbasiclogin.service.user;

import com.example.springbootbasiclogin.constant.AuthResponseCode;
import com.example.springbootbasiclogin.dto.fusionauth.FusionAuthUserProfile;
import com.example.springbootbasiclogin.dto.user.ChangePasswordRequest;
import com.example.springbootbasiclogin.dto.user.UserProfileUpdateRequest;
import com.example.springbootbasiclogin.dto.user.UserResponse;
import com.example.springbootbasiclogin.entity.Users;
import com.example.springbootbasiclogin.exception.CustomException;
import com.example.springbootbasiclogin.repo.RoleRepository;
import com.example.springbootbasiclogin.repo.UserRepository;
import com.example.springbootbasiclogin.service.audit.SecurityAuditService;
import com.example.springbootbasiclogin.service.auth.TokenService;
import com.example.springbootbasiclogin.service.fusionauth.FusionAuthUserService;
import com.example.springbootbasiclogin.service.jwt.JwtService;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.ReactiveSecurityContextHolder;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.stereotype.Service;
import org.springframework.transaction.reactive.TransactionalOperator;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.security.Principal;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Function;
import java.util.stream.Collectors;

@Service
@RequiredArgsConstructor
public class UserServiceImpl implements UserService {

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final FusionAuthUserService fusionAuthUserService;
    private final TokenService tokenService;
    private final TransactionalOperator transactionalOperator;
    private final SecurityAuditService securityAuditService;

    @Override
    public Flux<UserResponse> findAll() {
        return findAll(null, 0, 50);
    }

    @Override
    public Flux<UserResponse> findAll(int page, int size) {
        return findAll(null, page, size);
    }

    @Override
    public Flux<UserResponse> findAll(String query, int page, int size) {
        if (query != null && !query.isBlank()) {
            return searchUsersViaCiam(query, page, size);
        }
        int limit = Math.min(Math.max(size, 1), 100);
        long offset = (long) Math.max(page, 0) * limit;
        return hydrateUserList(userRepository.findAllPaginated(limit, offset));
    }

    /**
     * Keyset/cursor pagination avoiding expensive OFFSET scans on large user tables.
     */
    @Override
    public Flux<UserResponse> findAllAfterCursor(int afterId, int size) {
        int limit = Math.min(Math.max(size, 1), 100);
        return hydrateUserList(userRepository.findAllAfterCursor(Math.max(afterId, 0), limit));
    }

    private Flux<UserResponse> hydrateUserList(Flux<Users> usersFlux) {
        return usersFlux.collectList()
                .flatMapMany(users -> {
                    if (users.isEmpty()) {
                        return Flux.empty();
                    }
                    List<String> fusionAuthIds = users.stream()
                            .map(Users::getFusionAuthUserId)
                            .filter(id -> id != null && !id.isBlank())
                            .toList();

                    return fusionAuthUserService.getUserProfilesBatch(fusionAuthIds)
                            .flatMapMany(profilesMap -> Flux.fromIterable(users)
                                    .map(u -> UserResponse.from(u,
                                            u.getFusionAuthUserId() != null
                                                    ? profilesMap.get(u.getFusionAuthUserId())
                                                    : null)));
                });
    }

    private Flux<UserResponse> searchUsersViaCiam(String query, int page, int size) {
        return fusionAuthUserService.searchUsers(query, page, size)
                .flatMapMany(profiles -> {
                    if (profiles.isEmpty()) {
                        return Flux.empty();
                    }
                    List<String> faIds = profiles.stream()
                            .map(FusionAuthUserProfile::getId)
                            .filter(Objects::nonNull)
                            .toList();

                    return userRepository.findAllByFusionAuthUserIdIn(faIds)
                            .collect(Collectors.toMap(Users::getFusionAuthUserId, Function.identity(), (a, b) -> a))
                            .defaultIfEmpty(Map.of())
                            .flatMapMany(localMap -> Flux.fromIterable(profiles)
                                    .map(profile -> {
                                        Users local = localMap.get(profile.getId());
                                        if (local != null) {
                                            return UserResponse.from(local, profile);
                                        }
                                        Users synthetic = new Users();
                                        synthetic.setFusionAuthUserId(profile.getId());
                                        synthetic.setUsername(profile.getUsername());
                                        synthetic.setEmail(profile.getEmail());
                                        synthetic.setActive(profile.isActive());
                                        synthetic.setVerified(profile.isVerified());
                                        return UserResponse.from(synthetic, profile);
                                    }));
                });
    }

    @Override
    public Mono<Users> findById(int theId) {
        return userRepository.findById(theId)
                .switchIfEmpty(Mono.error(new CustomException(AuthResponseCode.AUTH_000404_NOT_FOUND)));
    }

    @Override
    public Mono<UserResponse> findByIdAuthorized(int theId, Principal principal) {
        return findById(theId)
                .flatMap(user -> verifyOwnershipOrAdmin(user, principal).thenReturn(user))
                .flatMap(this::hydrateUserResponse);
    }

    @Override
    public Mono<UserResponse> getCurrentUser(Principal principal) {
        return resolveCurrentUser(principal)
                .flatMap(this::hydrateUserResponse);
    }

    @Override
    public Mono<UserResponse> updateProfile(int id, UserProfileUpdateRequest request, Principal principal) {
        return findById(id)
                .flatMap(existingUser -> verifyOwnershipOrAdmin(existingUser, principal).thenReturn(existingUser))
                .flatMap(existingUser -> updateProfileForUser(existingUser, request));
    }

    @Override
    public Mono<UserResponse> updateCurrentUser(UserProfileUpdateRequest request, Principal principal) {
        return resolveCurrentUser(principal)
                .flatMap(existingUser -> updateProfileForUser(existingUser, request));
    }

    @Override
    public Mono<String> changePassword(int id, ChangePasswordRequest request, Principal principal) {
        return findById(id)
                .flatMap(user -> verifyOwnershipOrAdmin(user, principal).thenReturn(user))
                .flatMap(user -> changePasswordForUser(user, request));
    }

    @Override
    public Mono<String> changeCurrentPassword(ChangePasswordRequest request, Principal principal) {
        return resolveCurrentUser(principal)
                .flatMap(user -> changePasswordForUser(user, request));
    }

    @Override
    public Mono<String> deleteById(int userId) {
        return userRepository.findById(userId)
                .switchIfEmpty(Mono.error(new CustomException(AuthResponseCode.AUTH_000404_NOT_FOUND)))
                .flatMap(user -> {
                    Mono<Void> deleteInCiam = (user.getFusionAuthUserId() != null && !user.getFusionAuthUserId().isBlank())
                            ? fusionAuthUserService.deleteUser(user.getFusionAuthUserId(), true)
                            : Mono.empty();

                    Mono<Void> deleteLocalTx = transactionalOperator.transactional(
                            roleRepository.deleteByUserId(userId)
                                    .then(userRepository.deleteById(userId))
                    );

                    return deleteInCiam
                            .then(tokenService.revokeUserTokens(user))
                            .then(deleteLocalTx)
                            .then(securityAuditService.record(
                                    "USER_DELETED",
                                    JwtService.resolveSubject(user),
                                    user.getUsername(),
                                    "SUCCESS",
                                    Map.of("deletedUserId", userId)))
                            .thenReturn("Deleted user id - " + userId);
                });
    }

    private Mono<UserResponse> hydrateUserResponse(Users user) {
        return resolveProfile(user)
                .map(profile -> UserResponse.from(user, profile))
                .onErrorResume(e -> Mono.just(UserResponse.from(user)))
                .defaultIfEmpty(UserResponse.from(user));
    }

    private Mono<UserResponse> updateProfileForUser(Users existingUser, UserProfileUpdateRequest request) {
        return ensureFusionAuthUserId(existingUser)
                .flatMap(fusionAuthUserId -> fusionAuthUserService.updateUserProfile(fusionAuthUserId, request))
                .map(updatedProfile -> UserResponse.from(existingUser, updatedProfile));
    }

    /**
     * Updates password in FusionAuth and revokes all existing tokens so compromised sessions expire immediately.
     */
    private Mono<String> changePasswordForUser(Users user, ChangePasswordRequest request) {
        String loginId = user.getUsername() != null && !user.getUsername().isBlank()
                ? user.getUsername()
                : user.getEmail();
        return fusionAuthUserService.changePassword(
                        loginId, request.getCurrentPassword(), request.getNewPassword())
                .then(tokenService.revokeUserTokens(user))
                .then(securityAuditService.record(
                        "PASSWORD_CHANGED",
                        JwtService.resolveSubject(user),
                        user.getUsername(),
                        "SUCCESS",
                        Map.of("tokensRevoked", true)))
                .thenReturn("Password updated successfully.");
    }

    private Mono<Users> resolveCurrentUser(Principal principal) {
        if (principal == null || principal.getName() == null || principal.getName().isBlank()) {
            return Mono.error(new CustomException(AuthResponseCode.AUTH_000401_UNAUTHORIZED));
        }
        String key = principal.getName();
        return userRepository.findByFusionAuthUserId(key)
                .switchIfEmpty(Mono.defer(() -> userRepository.findByUsername(key)))
                .switchIfEmpty(Mono.error(new CustomException(AuthResponseCode.AUTH_000404_NOT_FOUND)));
    }

    private Mono<FusionAuthUserProfile> resolveProfile(Users user) {
        if (user.getFusionAuthUserId() != null && !user.getFusionAuthUserId().isBlank()) {
            return fusionAuthUserService.getUserProfile(user.getFusionAuthUserId());
        }
        return fusionAuthUserService.findUserByEmailOrUsername(user.getEmail(), user.getUsername())
                .flatMap(profile -> {
                    user.setFusionAuthUserId(profile.getId());
                    return userRepository.save(user).thenReturn(profile);
                });
    }

    private Mono<String> ensureFusionAuthUserId(Users user) {
        if (user.getFusionAuthUserId() != null && !user.getFusionAuthUserId().isBlank()) {
            return Mono.just(user.getFusionAuthUserId());
        }
        return fusionAuthUserService.findUserByEmailOrUsername(user.getEmail(), user.getUsername())
                .flatMap(profile -> {
                    user.setFusionAuthUserId(profile.getId());
                    return userRepository.save(user).thenReturn(profile.getId());
                })
                .switchIfEmpty(Mono.error(new CustomException(AuthResponseCode.AUTH_000110_USER_NOT_REGISTERED)));
    }

    private Mono<Void> verifyOwnershipOrAdmin(Users targetUser, Principal principal) {
        if (principal == null || principal.getName() == null) {
            return Mono.error(new CustomException(AuthResponseCode.AUTH_000401_UNAUTHORIZED));
        }
        String principalName = principal.getName();
        if (principalName.equals(targetUser.getFusionAuthUserId())
                || principalName.equals(targetUser.getUsername())) {
            return Mono.empty();
        }
        if (principal instanceof Authentication auth && hasAdminRole(auth)) {
            return Mono.empty();
        }
        return ReactiveSecurityContextHolder.getContext()
                .mapNotNull(SecurityContext::getAuthentication)
                .filter(UserServiceImpl::hasAdminRole)
                .switchIfEmpty(Mono.error(new CustomException(AuthResponseCode.AUTH_000403_ACCESS_DENIED)))
                .then();
    }

    private static boolean hasAdminRole(Authentication auth) {
        return auth != null && auth.getAuthorities().stream()
                .anyMatch(a -> "ROLE_ADMIN".equalsIgnoreCase(a.getAuthority())
                        || "ADMIN".equalsIgnoreCase(a.getAuthority()));
    }
}
