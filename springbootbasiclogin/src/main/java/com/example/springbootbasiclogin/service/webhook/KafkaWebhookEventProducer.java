package com.example.springbootbasiclogin.service.webhook;

import com.example.springbootbasiclogin.dto.webhook.WebhookEventMessage;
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

@Slf4j
@Component
@Profile("kafka")
@RequiredArgsConstructor
public class KafkaWebhookEventProducer implements WebhookEventDispatcher {

    private final KafkaTemplate<String, Object> kafkaTemplate;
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

                WebhookEventMessage message = new WebhookEventMessage(eventId, eventType, partitionKey, userJson);
                log.info("Publishing FusionAuth webhook {} ({}) for key={} to topic '{}'",
                        SanitizeUtil.forLog(eventId),
                        SanitizeUtil.forLog(eventType),
                        SanitizeUtil.forLog(partitionKey),
                        SanitizeUtil.forLog(fusionAuthEventsTopic));

                return Mono.fromFuture(kafkaTemplate.send(fusionAuthEventsTopic, partitionKey, message))
                        .then();
            } catch (Exception e) {
                return Mono.error(e);
            }
        });
    }
}
