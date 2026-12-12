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
import com.example.springbootbasiclogin.service.audit.SecurityAuditService;
import com.example.springbootbasiclogin.service.fusionauth.FusionAuthUserService;
import com.example.springbootbasiclogin.service.jwt.JwtService;
import io.micrometer.core.instrument.MeterRegistry;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.security.core.userdetails.ReactiveUserDetailsService;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

import java.util.Map;

@Service
@Slf4j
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
    private final SecurityAuditService securityAuditService;
    private final ObjectProvider<MeterRegistry> meterRegistryProvider;

    public AuthService(
            UserRepository userRepository,
            RoleRepository roleRepository,
            LoginRateLimiterService loginRateLimiterService,
            TokenService tokenService,
            RegistrationService registrationService,
            PasswordService passwordService,
            FusionAuthUserService fusionAuthUserService,
            UserStubSyncHelper userStubSyncHelper,
            RoleSyncHelper roleSyncHelper,
            SecurityAuditService securityAuditService,
            ObjectProvider<MeterRegistry> meterRegistryProvider) {
        this.userRepository = userRepository;
        this.roleRepository = roleRepository;
        this.loginRateLimiterService = loginRateLimiterService;
        this.tokenService = tokenService;
        this.registrationService = registrationService;
        this.passwordService = passwordService;
        this.fusionAuthUserService = fusionAuthUserService;
        this.userStubSyncHelper = userStubSyncHelper;
        this.roleSyncHelper = roleSyncHelper;
        this.securityAuditService = securityAuditService;
        this.meterRegistryProvider = meterRegistryProvider;
    }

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
        return loginUser(request, null);
    }

    public Mono<TokenResponse> loginUser(LoginRequest request, String clientIp) {
        return loginRateLimiterService.isLocked(request.getUsername(), clientIp)
                .flatMap(locked -> {
                    if (Boolean.TRUE.equals(locked)) {
                        recordLoginMetric("rate_limited");
                        return securityAuditService.record(
                                        "LOGIN_RATE_LIMITED", null, request.getUsername(), null, "BLOCKED", clientIp, Map.of())
                                .then(Mono.error(new CustomException(AuthResponseCode.AUTH_000429_TOO_MANY_REQUESTS)));
                    }
                    return fusionAuthUserService.authenticate(request.getUsername(), request.getPassword())
                            .onErrorResume(CustomException.class, ex -> {
                                if (ex.getAuthResponseCode() == AuthResponseCode.AUTH_000104_INVALID_AUTHENTICATION) {
                                    recordLoginMetric("invalid_credentials");
                                    return loginRateLimiterService.recordFailedAttempt(request.getUsername(), clientIp)
                                            .then(securityAuditService.record(
                                                    "LOGIN_FAILED", null, request.getUsername(), null, "FAILURE", clientIp,
                                                    Map.of("reason", ex.getAuthResponseCode().getCode())))
                                            .then(Mono.error(ex));
                                }
                                recordLoginMetric("error");
                                return Mono.error(ex);
                            })
                            .flatMap(ciamProfile -> {
                                if (!ciamProfile.isActive()) {
                                    recordLoginMetric("inactive");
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
                                                        .flatMap(roles -> {
                                                            TokenResponse tokens = tokenService.buildTokenResponse(savedUser, roles);
                                                            recordLoginMetric("success");
                                                            return securityAuditService.record(
                                                                            "LOGIN_SUCCESS",
                                                                            JwtService.resolveSubject(savedUser),
                                                                            savedUser.getUsername(),
                                                                            JwtService.resolveSubject(savedUser),
                                                                            "SUCCESS",
                                                                            clientIp,
                                                                            Map.of("roles", roles))
                                                                    .thenReturn(tokens);
                                                        })));
                            });
                });
    }

    /**
     * Treats FusionAuth as Source of Truth for email verification status:
     * if FusionAuth reports verified=true, login succeeds and heals any stale local verified=false stub.
     */
    private Mono<Users> syncAndVerifyForLogin(FusionAuthUserProfile ciamProfile) {
        return userStubSyncHelper.findLocalUser(ciamProfile.getId(), ciamProfile.getEmail(), ciamProfile.getUsername())
                .flatMap(existing -> {
                    boolean effectivelyVerified = ciamProfile.isVerified() || existing.isVerified();
                    if (!effectivelyVerified) {
                        return Mono.<Users>error(new CustomException(AuthResponseCode.AUTH_000202_INVALID_VERIFICATION_LINK));
                    }
                    return syncOnSuccessfulLogin(ciamProfile, effectivelyVerified);
                })
                .switchIfEmpty(Mono.defer(() -> {
                    if (!ciamProfile.isVerified()) {
                        return Mono.error(new CustomException(AuthResponseCode.AUTH_000202_INVALID_VERIFICATION_LINK));
                    }
                    return syncOnSuccessfulLogin(ciamProfile, true);
                }));
    }

    private Mono<Users> syncOnSuccessfulLogin(FusionAuthUserProfile ciamProfile, boolean verified) {
        String effectiveUsername = ciamProfile.getUsername() != null
                ? ciamProfile.getUsername()
                : ciamProfile.getEmail();
        return userStubSyncHelper.upsertStub(
                        ciamProfile.getId(),
                        effectiveUsername,
                        ciamProfile.getEmail(),
                        true,
                        verified,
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

    public Mono<String> logout(String principalKey) {
        return userRepository.findByFusionAuthUserId(principalKey)
                .switchIfEmpty(Mono.defer(() -> userRepository.findByUsername(principalKey)))
                .switchIfEmpty(Mono.error(new CustomException(AuthResponseCode.AUTH_000110_USER_NOT_REGISTERED)))
                .flatMap(user -> tokenService.revokeUserTokens(user)
                        .then(securityAuditService.record(
                                "LOGOUT",
                                JwtService.resolveSubject(user),
                                user.getUsername(),
                                "SUCCESS",
                                Map.of()))
                        .thenReturn("Logout successful"));
    }

    private void recordLoginMetric(String outcome) {
        MeterRegistry registry = meterRegistryProvider.getIfAvailable();
        if (registry != null) {
            registry.counter("auth_login_attempts_total", "outcome", outcome).increment();
        }
    }
}
