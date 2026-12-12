package com.example.springbootbasiclogin.service.webhook;

import com.example.springbootbasiclogin.config.ApplicationPropertiesConfig;
import com.example.springbootbasiclogin.dto.webhook.WebhookEventMessage;
import com.example.springbootbasiclogin.service.outbox.OutboxService;
import com.example.springbootbasiclogin.util.SanitizeUtil;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Profile;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

/**
 * Dispatches verified FusionAuth webhook events into the Transactional Outbox (so the webhook
 * idempotency claim and event publication commit atomically), with direct Kafka fallback if outbox is disabled.
 */
@Slf4j
@Component
@Profile("kafka")
@RequiredArgsConstructor
public class KafkaWebhookEventProducer implements WebhookEventDispatcher {

    private final OutboxService outboxService;
    private final KafkaTemplate<String, String> kafkaTemplate;
    private final ApplicationPropertiesConfig properties;
    private final ObjectMapper objectMapper;

    @Value("${app.kafka.topics.fusionauth-events:fusionauth-events}")
    private String fusionAuthEventsTopic;

    @Override
    public Mono<Void> dispatch(String eventId, String eventType, JsonNode userNode) {
        return Mono.defer(() -> {
            try {
                String userId = userNode != null ? userNode.path("id").asText(null) : null;
                String email = userNode != null ? userNode.path("email").asText(null) : null;
                String partitionKey = (userId != null && !userId.isBlank()) ? userId
                        : ((email != null && !email.isBlank()) ? email : eventId);
                String userJson = userNode != null ? objectMapper.writeValueAsString(userNode) : "{}";
                Long lastUpdateInstant = (userNode != null && userNode.hasNonNull("lastUpdateInstant"))
                        ? userNode.path("lastUpdateInstant").asLong()
                        : System.currentTimeMillis();

                WebhookEventMessage message = new WebhookEventMessage(
                        eventId, eventType, partitionKey, userJson, lastUpdateInstant);

                if (properties.getAuth().getOutbox().isEnabled()) {
                    log.debug("Enqueueing FusionAuth webhook {} ({}) to transactional outbox for topic '{}'",
                            SanitizeUtil.forLog(eventId), SanitizeUtil.forLog(eventType), fusionAuthEventsTopic);
                    return outboxService.enqueue(
                                    "WEBHOOK_EVENT",
                                    eventId,
                                    eventType,
                                    fusionAuthEventsTopic,
                                    partitionKey,
                                    message)
                            .then();
                }

                String json = objectMapper.writeValueAsString(message);
                return Mono.fromFuture(kafkaTemplate.send(fusionAuthEventsTopic, partitionKey, json)).then();
            } catch (Exception e) {
                return Mono.error(e);
            }
        });
    }
}
