package com.example.springbootbasiclogin.service.mail;

import com.example.springbootbasiclogin.dto.mail.EmailNotificationMessage;
import com.example.springbootbasiclogin.model.AuthEmail;
import com.example.springbootbasiclogin.util.SanitizeUtil;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.micrometer.core.instrument.MeterRegistry;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Profile;
import org.springframework.kafka.annotation.BackOff;
import org.springframework.kafka.annotation.DltHandler;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.kafka.annotation.RetryableTopic;
import org.springframework.kafka.retrytopic.DltStrategy;
import org.springframework.kafka.support.KafkaHeaders;
import org.springframework.messaging.handler.annotation.Header;
import org.springframework.stereotype.Component;

/**
 * Consumes decoupled email notification events from Kafka in a dedicated consumer group
 * with exponential-backoff non-blocking retries and DLT alerting.
 */
@Component
@Profile("kafka")
@Slf4j
public class KafkaEmailNotificationConsumer {

    private final EmailService emailService;
    private final ObjectMapper objectMapper;
    private final ObjectProvider<MeterRegistry> meterRegistryProvider;

    public KafkaEmailNotificationConsumer(
            EmailService emailService,
            ObjectMapper objectMapper,
            ObjectProvider<MeterRegistry> meterRegistryProvider) {
        this.emailService = emailService;
        this.objectMapper = objectMapper;
        this.meterRegistryProvider = meterRegistryProvider;
    }

    @RetryableTopic(
            attempts = "4",
            backOff = @BackOff(delay = 2000, multiplier = 2.0),
            dltTopicSuffix = "-dead-letter",
            dltStrategy = DltStrategy.FAIL_ON_ERROR
    )
    @KafkaListener(
            id = "emailNotificationListener",
            topics = "${app.kafka.topics.email-notifications:email-notifications}",
            groupId = "${app.kafka.groups.notifications:email-notification-group}")
    public void processNotification(String rawPayload) throws Exception {
        if (rawPayload == null || rawPayload.isBlank()) {
            return;
        }
        EmailNotificationMessage msg = objectMapper.readValue(rawPayload, EmailNotificationMessage.class);
        AuthEmail authEmail = new AuthEmail(msg.getRecipientEmail(), msg.getSubject(), msg.getContent());
        if (EmailNotificationMessage.TYPE_RESET_PASSWORD.equals(msg.getType())) {
            emailService.sendResetPasswordLink(authEmail, msg.getActionLinkOrToken());
        } else {
            emailService.sendVerifyLink(authEmail, msg.getActionLinkOrToken());
        }
        MeterRegistry registry = meterRegistryProvider.getIfAvailable();
        if (registry != null) {
            registry.counter("auth_emails_sent_total", "type", msg.getType()).increment();
        }
    }

    @DltHandler
    public void handleDlt(String rawPayload, @Header(KafkaHeaders.RECEIVED_TOPIC) String topic) {
        log.error("Email notification routed to Dead Letter Topic ({}): payloadLength={}",
                SanitizeUtil.forLog(topic), rawPayload != null ? rawPayload.length() : 0);
        MeterRegistry registry = meterRegistryProvider.getIfAvailable();
        if (registry != null) {
            registry.counter("kafka_dlt_messages_total", "topic", topic).increment();
        }
    }
}
