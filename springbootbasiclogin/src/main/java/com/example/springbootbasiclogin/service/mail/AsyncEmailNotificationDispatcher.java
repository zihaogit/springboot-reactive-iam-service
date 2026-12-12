package com.example.springbootbasiclogin.service.mail;

import com.example.springbootbasiclogin.dto.mail.EmailNotificationMessage;
import com.example.springbootbasiclogin.model.AuthEmail;
import com.example.springbootbasiclogin.util.SanitizeUtil;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

/**
 * Non-Kafka fallback email dispatcher that executes SMTP/log delivery asynchronously
 * without stalling HTTP request latency or leaking timing side-channels.
 */
@Component
@Profile("!kafka")
@RequiredArgsConstructor
@Slf4j
public class AsyncEmailNotificationDispatcher implements EmailNotificationDispatcher {

    private final EmailService emailService;

    @Override
    public Mono<Void> dispatch(EmailNotificationMessage message) {
        return Mono.fromRunnable(() -> deliver(message))
                .subscribeOn(Schedulers.boundedElastic())
                .doOnError(err -> log.error("Async email delivery failed for type={} recipient={}: {}",
                        SanitizeUtil.forLog(message.getType()),
                        SanitizeUtil.forLog(message.getRecipientEmail()),
                        SanitizeUtil.forLog(err.getMessage())))
                .onErrorResume(err -> Mono.empty())
                .then();
    }

    public void deliver(EmailNotificationMessage message) {
        AuthEmail authEmail = new AuthEmail(
                message.getRecipientEmail(),
                message.getSubject(),
                message.getContent());
        if (EmailNotificationMessage.TYPE_RESET_PASSWORD.equals(message.getType())) {
            emailService.sendResetPasswordLink(authEmail, message.getActionLinkOrToken());
        } else {
            emailService.sendVerifyLink(authEmail, message.getActionLinkOrToken());
        }
    }
}
