package com.example.springbootbasiclogin.service.mail;

import com.example.springbootbasiclogin.model.AuthEmail;
import com.example.springbootbasiclogin.util.SanitizeUtil;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Service;

@Service
@ConditionalOnProperty(value = "auth.mail-config.provider", havingValue = "log")
@Slf4j
@SuppressWarnings({"java:S5145", "java:S1130"})
public class LogEmailService implements EmailService {

    @Override
    public void sendVerifyLink(AuthEmail authEmail, String verifyLink) {
        String safeEmail = SanitizeUtil.forLog(authEmail.getEmail());
        String safeSubject = SanitizeUtil.forLog(authEmail.getSubject());
        log.info("Start sending verification link to {}", safeEmail);
        log.info("Email subject: {}", safeSubject);
        log.debug("[DEV EMAIL] Verification link generated for {} (token redacted)", safeEmail);
        log.info("Finish sending email");
    }

    @Override
    public void sendResetPasswordLink(AuthEmail authEmail, String resetLink) {
        String safeEmail = SanitizeUtil.forLog(authEmail.getEmail());
        String safeSubject = SanitizeUtil.forLog(authEmail.getSubject());
        log.info("Start sending reset password link to {}", safeEmail);
        log.info("Email subject: {}", safeSubject);
        log.debug("[DEV EMAIL] Reset password link generated for {} (token redacted)", safeEmail);
        log.info("Finish sending email");
    }
}
