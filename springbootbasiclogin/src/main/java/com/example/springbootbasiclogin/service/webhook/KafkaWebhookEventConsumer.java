package com.example.springbootbasiclogin.service.webhook;

import com.example.springbootbasiclogin.dto.webhook.WebhookEventMessage;
import com.example.springbootbasiclogin.exception.CustomException;
import com.example.springbootbasiclogin.util.SanitizeUtil;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.annotation.Profile;
import org.springframework.kafka.annotation.BackOff;
import org.springframework.kafka.annotation.DltHandler;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.kafka.annotation.RetryableTopic;
import org.springframework.kafka.retrytopic.DltStrategy;
import org.springframework.kafka.support.KafkaHeaders;
import org.springframework.messaging.handler.annotation.Header;
import org.springframework.stereotype.Component;

@Slf4j
@Component
@Profile("kafka")
@RequiredArgsConstructor
public class KafkaWebhookEventConsumer {

    private final WebhookEventService webhookEventService;
    private final ObjectMapper objectMapper;

    @RetryableTopic(
            attempts = "4",
            backOff = @BackOff(delay = 1000, multiplier = 2.0),
            exclude = {
                    IllegalArgumentException.class,
                    CustomException.class
            },
            dltTopicSuffix = "-dead-letter",
            dltStrategy = DltStrategy.FAIL_ON_ERROR
    )
    @KafkaListener(
            topics = "${app.kafka.topics.fusionauth-events:fusionauth-events}",
            groupId = "${spring.kafka.consumer.group-id:bulk-job-group}")
    public void processWebhookEvent(WebhookEventMessage message) throws Exception {
        if (message == null) {
            log.warn("Kafka consumer received null FusionAuth webhook message, skipping");
            return;
        }
        log.info("Kafka consumer processing FusionAuth event {} ({})",
                SanitizeUtil.forLog(message.getEventId()),
                SanitizeUtil.forLog(message.getEventType()));
        JsonNode userNode = objectMapper.readTree(message.getUserJson() != null ? message.getUserJson() : "{}");
        webhookEventService.processEvent(message.getEventType(), userNode, message.getEventId()).block();
    }

    @DltHandler
    public void handleDlt(WebhookEventMessage message, @Header(KafkaHeaders.RECEIVED_TOPIC) String topic) {
        String eventId = message != null ? message.getEventId() : null;
        String eventType = message != null ? message.getEventType() : null;
        log.error("FusionAuth webhook event {} ({}) ended up in Dead Letter Topic: {}",
                SanitizeUtil.forLog(eventId),
                SanitizeUtil.forLog(eventType),
                SanitizeUtil.forLog(topic));
    }
}
