package com.example.springbootbasiclogin.service.auth;

import com.example.springbootbasiclogin.constant.AuthResponseCode;
import com.example.springbootbasiclogin.dto.auth.LoginRequest;
import com.example.springbootbasiclogin.dto.auth.RefreshTokenRequest;
import com.example.springbootbasiclogin.dto.auth.RegisterRequest;
import com.example.springbootbasiclogin.dto.auth.ResetPasswordRequest;
import com.example.springbootbasiclogin.dto.auth.TokenResponse;
import com.example.springbootbasiclogin.dto.fusionauth.FusionAuthUserProfile;
import com.example.springbootbasiclogin.entity.Roles;
import com.example.springbootbasiclogin.entity.Users;
import com.example.springbootbasiclogin.exception.CustomException;
import com.example.springbootbasiclogin.helper.RoleSyncHelper;
import com.example.springbootbasiclogin.helper.UserStubSyncHelper;
import com.example.springbootbasiclogin.repo.RoleRepository;
import com.example.springbootbasiclogin.repo.UserRepository;
import com.example.springbootbasiclogin.service.fusionauth.FusionAuthUserService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.core.userdetails.ReactiveUserDetailsService;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

@Service
@Slf4j
@RequiredArgsConstructor
public class AuthService implements ReactiveUserDetailsService {

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final LoginRateLimiterService loginRateLimiterService;
    private final TokenService tokenService;
    private final RegistrationService registrationService;
    private final PasswordService passwordService;
    private final FusionAuthUserService fusionAuthUserService;
    private final UserStubSyncHelper userStubSyncHelper;
    private final RoleSyncHelper roleSyncHelper;

    // Find User + Roles using username required by reactive user details service
    @Override
    public Mono<UserDetails> findByUsername(String username) {
        return userRepository
                .findByUsername(username)
                .flatMap(user -> roleRepository
                        .findByUserId(user.getId())
                        .map(Roles::getRole)
                        .collectList()
                        .map(roles -> User
                                .withUsername(user.getUsername())
                                .password("")
                                .roles(roles.toArray(String[]::new))
                                .build()));
    }

    public Mono<TokenResponse> loginUser(LoginRequest request) {
        return loginRateLimiterService.isLocked(request.getUsername())
                .flatMap(locked -> {
                    if (Boolean.TRUE.equals(locked)) {
                        return Mono.error(new CustomException(AuthResponseCode.AUTH_000403_ACCESS_DENIED));
                    }
                    return fusionAuthUserService.authenticate(request.getUsername(), request.getPassword())
                            .onErrorResume(CustomException.class, ex -> {
                                if (ex.getAuthResponseCode() == AuthResponseCode.AUTH_000104_INVALID_AUTHENTICATION) {
                                    return loginRateLimiterService.recordFailedAttempt(request.getUsername())
                                            .then(Mono.error(ex));
                                }
                                return Mono.error(ex);
                            })
                            .flatMap(ciamProfile -> {
                                if (!ciamProfile.isActive()) {
                                    return userStubSyncHelper.findLocalUser(
                                                    ciamProfile.getId(), ciamProfile.getEmail(), ciamProfile.getUsername())
                                            .flatMap(existing -> {
                                                existing.setActive(false);
                                                return userRepository.save(existing);
                                            })
                                            .then(Mono.error(new CustomException(AuthResponseCode.AUTH_000401_UNAUTHORIZED)));
                                }
                                return syncAndVerifyForLogin(ciamProfile)
                                        .flatMap(savedUser -> loginRateLimiterService.resetAttempts(request.getUsername())
                                                .then(roleRepository.findByUserId(savedUser.getId())
                                                        .map(Roles::getRole)
                                                        .collectList()
                                                        .map(roles -> tokenService.buildTokenResponse(savedUser, roles))));
                            });
                });
    }

    private Mono<Users> syncAndVerifyForLogin(FusionAuthUserProfile ciamProfile) {
        return userStubSyncHelper.findLocalUser(ciamProfile.getId(), ciamProfile.getEmail(), ciamProfile.getUsername())
                .flatMap(existing -> {
                    if (!existing.isVerified() && !ciamProfile.isVerified()) {
                        return Mono.error(new CustomException(AuthResponseCode.AUTH_000202_INVALID_VERIFICATION_LINK));
                    }
                    if (!existing.isVerified()) {
                        return Mono.error(new CustomException(AuthResponseCode.AUTH_000202_INVALID_VERIFICATION_LINK));
                    }
                    return syncOnSuccessfulLogin(ciamProfile);
                })
                .switchIfEmpty(Mono.defer(() -> {
                    // User created directly in FusionAuth (JIT self-healing stub creation)
                    if (!ciamProfile.isVerified()) {
                        return Mono.error(new CustomException(AuthResponseCode.AUTH_000202_INVALID_VERIFICATION_LINK));
                    }
                    return syncOnSuccessfulLogin(ciamProfile);
                }));
    }

    private Mono<Users> syncOnSuccessfulLogin(FusionAuthUserProfile ciamProfile) {
        String effectiveUsername = ciamProfile.getUsername() != null
                ? ciamProfile.getUsername()
                : ciamProfile.getEmail();
        return userStubSyncHelper.upsertStub(
                        ciamProfile.getId(),
                        effectiveUsername,
                        ciamProfile.getEmail(),
                        true,
                        ciamProfile.isVerified(),
                        true)
                .flatMap(savedUser -> userStubSyncHelper.ensureRoles(
                                savedUser.getId(), ciamProfile.getRoles(), roleSyncHelper)
                        .thenReturn(savedUser));
    }

    public Mono<TokenResponse> generateTokensForUser(String username) {
        return tokenService.generateTokensForUser(username);
    }

    public Mono<TokenResponse> refreshToken(RefreshTokenRequest request) {
        return tokenService.refreshToken(request);
    }

    public Mono<Users> registerUser(RegisterRequest registerRequest) {
        return registrationService.registerUser(registerRequest);
    }

    public Mono<String> verifyEmail(int verifyOTP) {
        return registrationService.verifyEmail(verifyOTP);
    }

    public Mono<String> verifyEmail(int verifyOTP, String email) {
        return registrationService.verifyEmail(verifyOTP, email);
    }

    public Mono<String> forgetPassword(String email) {
        return passwordService.forgetPassword(email);
    }

    public Mono<String> resetPassword(ResetPasswordRequest resetPasswordRequest) {
        return passwordService.resetPassword(resetPasswordRequest);
    }

    /**
     * Logs out the user by revoking active JWTs in Redis without altering account-enabled state.
     */
    public Mono<String> logout(String principalKey) {
        return userRepository.findByFusionAuthUserId(principalKey)
                .switchIfEmpty(userRepository.findByUsername(principalKey))
                .switchIfEmpty(Mono.error(new CustomException(AuthResponseCode.AUTH_000110_USER_NOT_REGISTERED)))
                .flatMap(user -> tokenService.revokeUserTokens(user)
                        .thenReturn("Logout successful"));
    }
}
