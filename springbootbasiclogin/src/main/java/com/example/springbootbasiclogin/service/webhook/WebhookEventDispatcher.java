package com.example.springbootbasiclogin.service.webhook;

import com.fasterxml.jackson.databind.JsonNode;
import reactor.core.publisher.Mono;

/**
 * Dispatches verified FusionAuth webhook events either via Kafka (async retry/DLQ)
 * or directly in-process when Kafka profile is inactive.
 */
public interface WebhookEventDispatcher {

    Mono<Void> dispatch(String eventId, String eventType, JsonNode userNode);
}
