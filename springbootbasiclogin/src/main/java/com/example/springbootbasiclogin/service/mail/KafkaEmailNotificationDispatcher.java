package com.example.springbootbasiclogin.service.mail;

import com.example.springbootbasiclogin.config.ApplicationPropertiesConfig;
import com.example.springbootbasiclogin.dto.mail.EmailNotificationMessage;
import com.example.springbootbasiclogin.service.outbox.OutboxService;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Profile;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

/**
 * Decouples outbound emails from HTTP auth requests by persisting notifications into the
 * Transactional Outbox (topic: {@code email-notifications}), eliminating SMTP blocking and
 * timing side-channels on {@code /auths/fp} and {@code /auths/register}.
 */
@Component
@Profile("kafka")
@RequiredArgsConstructor
@Slf4j
public class KafkaEmailNotificationDispatcher implements EmailNotificationDispatcher {

    private final OutboxService outboxService;
    private final KafkaTemplate<String, String> kafkaTemplate;
    private final ApplicationPropertiesConfig properties;
    private final ObjectMapper objectMapper;

    @Value("${app.kafka.topics.email-notifications:email-notifications}")
    private String emailNotificationsTopic;

    @Override
    public Mono<Void> dispatch(EmailNotificationMessage message) {
        if (properties.getAuth().getOutbox().isEnabled()) {
            return outboxService.enqueue(
                            "EMAIL_NOTIFICATION",
                            message.getNotificationId(),
                            message.getType(),
                            emailNotificationsTopic,
                            message.getRecipientEmail(),
                            message)
                    .then();
        }
        return Mono.defer(() -> {
            try {
                String json = objectMapper.writeValueAsString(message);
                return Mono.fromFuture(kafkaTemplate.send(emailNotificationsTopic, message.getRecipientEmail(), json)).then();
            } catch (Exception e) {
                return Mono.error(e);
            }
        });
    }
}
