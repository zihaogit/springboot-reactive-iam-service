package com.example.springbootbasiclogin.dto.webhook;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * Durable Kafka message envelope for verified FusionAuth webhook events.
 * Carries {@code eventInstantMillis} for monotonic ordering guards on consumers.
 */
@Data
@NoArgsConstructor
@AllArgsConstructor
public class WebhookEventMessage {

    private String eventId;
    private String eventType;
    private String userKey;
    private String userJson;
    private Long eventInstantMillis;

    public WebhookEventMessage(String eventId, String eventType, String userKey, String userJson) {
        this(eventId, eventType, userKey, userJson, null);
    }
}
