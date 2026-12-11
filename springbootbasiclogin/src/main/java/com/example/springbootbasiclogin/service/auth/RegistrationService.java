package com.example.springbootbasiclogin.service.auth;

import com.example.springbootbasiclogin.config.ApplicationPropertiesConfig;
import com.example.springbootbasiclogin.constant.AuthResponseCode;
import com.example.springbootbasiclogin.dto.auth.RegisterRequest;
import com.example.springbootbasiclogin.entity.Users;
import com.example.springbootbasiclogin.exception.CustomException;
import com.example.springbootbasiclogin.helper.RoleSyncHelper;
import com.example.springbootbasiclogin.helper.UserStubSyncHelper;
import com.example.springbootbasiclogin.model.AuthEmail;
import com.example.springbootbasiclogin.repo.UserRepository;
import com.example.springbootbasiclogin.service.fusionauth.FusionAuthUserService;
import com.example.springbootbasiclogin.service.mail.EmailService;
import com.example.springbootbasiclogin.util.SanitizeUtil;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.List;

@Service
@Slf4j
@RequiredArgsConstructor
public class RegistrationService {

    private static final int OTP_MIN = 100_000;
    private static final int OTP_RANGE = 900_000;
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final UserRepository userRepository;
    private final EmailService emailService;
    private final ApplicationPropertiesConfig applicationProperties;
    private final OtpRedisService otpRedisService;
    private final FusionAuthUserService fusionAuthUserService;
    private final UserStubSyncHelper userStubSyncHelper;
    private final RoleSyncHelper roleSyncHelper;

    public Mono<Users> registerUser(RegisterRequest registerRequest) {
        Duration otpExpiry = applicationProperties.getAuth().getOtpExpiry();

        return userRepository.findByUsername(registerRequest.getUsername())
                .flatMap(existingUser -> {
                    if (!existingUser.isVerified()) {
                        // Resend verification email — generate new OTP, store in Redis, send email
                        int otp = generateOTP();
                        return otpRedisService.saveVerificationOtp(existingUser.getEmail(), otp, existingUser.getId(), otpExpiry)
                                .then(Mono.fromRunnable(() -> sendVerificationEmail(existingUser.getEmail(), otp))
                                        .subscribeOn(Schedulers.boundedElastic())
                                        .thenReturn(existingUser));
                    } else {
                        log.error("User is already registered and verified.");
                        return Mono.error(new CustomException(AuthResponseCode.AUTH_000109_USER_IS_REGISTERED));
                    }
                })
                .switchIfEmpty(Mono.defer(() ->
                        userRepository.findByEmail(registerRequest.getEmail())
                                .flatMap(existingEmailUser -> Mono.<Users>error(new CustomException(AuthResponseCode.AUTH_000107_EMAIL_REGISTERED_BEFORE)))
                                .switchIfEmpty(Mono.defer(() ->
                                        fusionAuthUserService.registerUser(
                                                        registerRequest.getUsername(),
                                                        registerRequest.getEmail(),
                                                        registerRequest.getPassword(),
                                                        false,
                                                        List.of("USER"))
                                                .flatMap(profile -> userStubSyncHelper.upsertStub(
                                                                profile.getId(),
                                                                registerRequest.getUsername(),
                                                                registerRequest.getEmail(),
                                                                true,
                                                                false,
                                                                false)
                                                        .flatMap(savedUser -> userStubSyncHelper.ensureRoles(
                                                                        savedUser.getId(),
                                                                        profile.getRoles(),
                                                                        roleSyncHelper)
                                                                .thenReturn(savedUser))
                                                        .onErrorResume(dbErr -> compensateFusionAuthCreate(profile.getId(), dbErr)))
                                                .flatMap(savedUser -> {
                                                    int otp = generateOTP();
                                                    return otpRedisService.saveVerificationOtp(
                                                                    savedUser.getEmail(), otp, savedUser.getId(), otpExpiry)
                                                            .then(Mono.fromRunnable(() -> sendVerificationEmail(savedUser.getEmail(), otp))
                                                                    .subscribeOn(Schedulers.boundedElastic())
                                                                    .thenReturn(savedUser));
                                                })))
                ));
    }

    private Mono<Users> compensateFusionAuthCreate(String fusionAuthUserId, Throwable dbErr) {
        return userRepository.findByFusionAuthUserId(fusionAuthUserId)
                .flatMap(existing -> Mono.<Users>error(dbErr))
                .switchIfEmpty(Mono.defer(() -> fusionAuthUserService.deleteUser(fusionAuthUserId, true)
                        .onErrorResume(cleanupErr -> {
                            log.warn("Compensating FusionAuth delete failed for id={}: {}",
                                    SanitizeUtil.forLog(fusionAuthUserId),
                                    SanitizeUtil.forLog(cleanupErr.getMessage()));
                            return Mono.empty();
                        })
                        .then(Mono.error(dbErr))));
    }

    public void sendVerificationEmail(String email, int otp) {
        String subject = "Email Verification";
        String baseUrl = applicationProperties.getApp().getBaseUrl();
        String encodedEmail = URLEncoder.encode(email, StandardCharsets.UTF_8);
        String verifyURL = baseUrl + "/auths/verify-email?email=" + encodedEmail + "&verifyOTP=" + otp;
        String content = "Please click the link below to verify your registration:<br>"
                + "<h3><a href=\"" + verifyURL + "\">VERIFY</a></h3>"
                + "Thank you,<br>Your company name.";

        AuthEmail authEmail = new AuthEmail(email, subject, content);
        emailService.sendVerifyLink(authEmail, verifyURL);
    }

    public Mono<String> verifyEmail(int verifyOTP) {
        return verifyEmail(verifyOTP, null);
    }

    public Mono<String> verifyEmail(int verifyOTP, String email) {
        return otpRedisService.getAndEvictVerificationOtp(email, verifyOTP)
                .flatMap(userId -> userRepository.findById(userId)
                        .flatMap(user -> fusionAuthUserService.verifyUserEmail(user.getFusionAuthUserId())
                                .then(Mono.defer(() -> {
                                    user.setVerified(true);
                                    return userRepository.save(user);
                                })))
                        .thenReturn("Email verified successfully."))
                .switchIfEmpty(Mono.error(new CustomException(AuthResponseCode.AUTH_000202_INVALID_VERIFICATION_LINK)));
    }

    private static int generateOTP() {
        return OTP_MIN + SECURE_RANDOM.nextInt(OTP_RANGE);
    }
}
