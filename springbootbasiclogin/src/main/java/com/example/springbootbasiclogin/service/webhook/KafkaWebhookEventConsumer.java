package com.example.springbootbasiclogin.service.webhook;

import com.example.springbootbasiclogin.dto.webhook.WebhookEventMessage;
import com.example.springbootbasiclogin.exception.CustomException;
import com.example.springbootbasiclogin.util.SanitizeUtil;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.micrometer.core.instrument.MeterRegistry;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Profile;
import org.springframework.data.redis.core.ReactiveRedisTemplate;
import org.springframework.kafka.annotation.BackOff;
import org.springframework.kafka.annotation.DltHandler;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.kafka.annotation.RetryableTopic;
import org.springframework.kafka.retrytopic.DltStrategy;
import org.springframework.kafka.support.KafkaHeaders;
import org.springframework.messaging.handler.annotation.Header;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

import java.time.Duration;

/**
 * Isolated webhook consumer in its own consumer group ({@code webhook-event-group}) so bulk-job
 * rebalances never disrupt IAM revocation webhooks. Includes consumer-side idempotency guard
 * and monotonic event ordering protection.
 */
@Slf4j
@Component
@Profile("kafka")
public class KafkaWebhookEventConsumer {

    private static final String CONSUMER_DEDUP_PREFIX = "webhook:consumed:";
    private static final Duration CONSUMER_DEDUP_TTL = Duration.ofHours(24);
    private static final Duration PROCESSING_TIMEOUT = Duration.ofSeconds(30);

    private final WebhookEventService webhookEventService;
    private final ReactiveRedisTemplate<String, String> redisTemplate;
    private final ObjectMapper objectMapper;
    private final ObjectProvider<MeterRegistry> meterRegistryProvider;

    public KafkaWebhookEventConsumer(
            WebhookEventService webhookEventService,
            ReactiveRedisTemplate<String, String> redisTemplate,
            ObjectMapper objectMapper,
            ObjectProvider<MeterRegistry> meterRegistryProvider) {
        this.webhookEventService = webhookEventService;
        this.redisTemplate = redisTemplate;
        this.objectMapper = objectMapper;
        this.meterRegistryProvider = meterRegistryProvider;
    }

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
            id = "webhookEventListener",
            topics = "${app.kafka.topics.fusionauth-events:fusionauth-events}",
            groupId = "${app.kafka.groups.webhooks:webhook-event-group}")
    public void processWebhookEvent(String rawPayload) throws Exception {
        if (rawPayload == null || rawPayload.isBlank()) {
            log.warn("Kafka webhook consumer received empty message, skipping");
            return;
        }
        WebhookEventMessage message = objectMapper.readValue(rawPayload, WebhookEventMessage.class);
        String dedupKey = CONSUMER_DEDUP_PREFIX + message.getEventId();

        // Consumer-side idempotency check (guards against Kafka at-least-once redelivery)
        Boolean alreadyConsumed = redisTemplate.hasKey(dedupKey)
                .onErrorReturn(false)
                .block(Duration.ofSeconds(3));
        if (Boolean.TRUE.equals(alreadyConsumed)) {
            log.info("Skipping already-consumed Kafka webhook event {} ({})",
                    SanitizeUtil.forLog(message.getEventId()), SanitizeUtil.forLog(message.getEventType()));
            return;
        }

        log.info("Kafka consumer processing FusionAuth event {} ({})",
                SanitizeUtil.forLog(message.getEventId()),
                SanitizeUtil.forLog(message.getEventType()));
        JsonNode userNode = objectMapper.readTree(message.getUserJson() != null ? message.getUserJson() : "{}");

        webhookEventService.processEvent(
                        message.getEventType(),
                        userNode,
                        message.getEventId(),
                        message.getEventInstantMillis())
                .then(redisTemplate.opsForValue().set(dedupKey, "1", CONSUMER_DEDUP_TTL)
                        .onErrorResume(e -> Mono.just(false))
                        .then())
                .block(PROCESSING_TIMEOUT);
    }

    @DltHandler
    public void handleDlt(String rawPayload, @Header(KafkaHeaders.RECEIVED_TOPIC) String topic) {
        log.error("FusionAuth webhook event routed to Dead Letter Topic ({}): payloadLength={}",
                SanitizeUtil.forLog(topic), rawPayload != null ? rawPayload.length() : 0);
        MeterRegistry registry = meterRegistryProvider.getIfAvailable();
        if (registry != null) {
            registry.counter("kafka_dlt_messages_total", "topic", topic).increment();
        }
    }
}
