package com.example.springbootbasiclogin.dto.webhook;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * Durable Kafka message envelope for verified FusionAuth webhook events.
 */
@Data
@NoArgsConstructor
@AllArgsConstructor
public class WebhookEventMessage {

    private String eventId;
    private String eventType;
    private String userKey;
    private String userJson;
}
