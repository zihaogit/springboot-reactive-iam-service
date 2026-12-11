package com.example.springbootbasiclogin.service.webhook;

import com.fasterxml.jackson.databind.JsonNode;
import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

@Component
@Profile("!kafka")
@RequiredArgsConstructor
public class DirectWebhookEventDispatcher implements WebhookEventDispatcher {

    private final WebhookEventService webhookEventService;

    @Override
    public Mono<Void> dispatch(String eventId, String eventType, JsonNode userNode) {
        return webhookEventService.processEvent(eventType, userNode, eventId);
    }
}
