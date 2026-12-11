package com.example.springbootbasiclogin.service.auth;

import com.example.springbootbasiclogin.config.ApplicationPropertiesConfig;
import com.example.springbootbasiclogin.constant.AuthResponseCode;
import com.example.springbootbasiclogin.dto.auth.ResetPasswordRequest;
import com.example.springbootbasiclogin.entity.Users;
import com.example.springbootbasiclogin.exception.CustomException;
import com.example.springbootbasiclogin.helper.RoleSyncHelper;
import com.example.springbootbasiclogin.helper.UserStubSyncHelper;
import com.example.springbootbasiclogin.model.AuthEmail;
import com.example.springbootbasiclogin.repo.UserRepository;
import com.example.springbootbasiclogin.service.fusionauth.FusionAuthUserService;
import com.example.springbootbasiclogin.service.mail.EmailService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.time.Duration;
import java.util.UUID;

@Service
@Slf4j
@RequiredArgsConstructor
public class PasswordService {

    private final UserRepository userRepository;
    private final EmailService emailService;
    private final ApplicationPropertiesConfig applicationProperties;
    private final OtpRedisService otpRedisService;
    private final FusionAuthUserService fusionAuthUserService;
    private final UserStubSyncHelper userStubSyncHelper;
    private final RoleSyncHelper roleSyncHelper;

    public Mono<String> forgetPassword(String email) {
        final String genericResponse = "If an account with that email exists, a password reset link has been dispatched.";
        Duration resetTokenExpiry = applicationProperties.getAuth().getResetTokenExpiry();

        return findOrJitSyncByEmail(email)
                .flatMap(user -> {
                    String resetToken = UUID.randomUUID().toString();
                    return otpRedisService.savePasswordResetToken(resetToken, user.getId(), resetTokenExpiry)
                            .flatMap(saved -> {
                                String subject = "Reset Password";
                                String baseUrl = applicationProperties.getApp().getBaseUrl();
                                String resetURL = baseUrl + "/reset-password/" + resetToken;
                                String content = "Forget Password? Please click the link below to change your password:<br>"
                                        + "<h3>" + resetURL + "</h3>"
                                        + "Bye Bye, Regards from:<br>"
                                        + "Your company name.";

                                AuthEmail authEmail = new AuthEmail(user.getEmail(), subject, content);
                                return Mono.fromRunnable(() -> emailService.sendResetPasswordLink(authEmail, resetToken))
                                        .subscribeOn(Schedulers.boundedElastic())
                                        .thenReturn(genericResponse);
                            });
                })
                .defaultIfEmpty(genericResponse);
    }

    public Mono<String> resetPassword(ResetPasswordRequest resetPasswordRequest) {
        return otpRedisService.getAndEvictPasswordResetToken(resetPasswordRequest.getVerificationToken())
                .flatMap(userId -> userRepository.findById(userId)
                        .flatMap(this::resolveFusionAuthId)
                        .flatMap(fusionAuthUserId -> fusionAuthUserService.resetPassword(
                                fusionAuthUserId, resetPasswordRequest.getPassword()))
                        .thenReturn("Password Reset successfully."))
                .switchIfEmpty(Mono.error(new CustomException(AuthResponseCode.AUTH_000202_INVALID_VERIFICATION_LINK)));
    }

    private Mono<Users> findOrJitSyncByEmail(String email) {
        return userRepository.findByEmail(email)
                .switchIfEmpty(Mono.defer(() -> fusionAuthUserService.findUserByEmailOrUsername(email, null)
                        .flatMap(profile -> userStubSyncHelper.upsertStub(
                                        profile.getId(),
                                        profile.getUsername() != null ? profile.getUsername() : profile.getEmail(),
                                        profile.getEmail(),
                                        profile.isActive(),
                                        profile.isVerified(),
                                        true)
                                .flatMap(saved -> userStubSyncHelper.ensureRoles(
                                                saved.getId(), profile.getRoles(), roleSyncHelper)
                                        .thenReturn(saved)))));
    }

    private Mono<String> resolveFusionAuthId(Users user) {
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
}
