package com.example.springbootbasiclogin.service.bulk;

import com.example.springbootbasiclogin.dto.bulk.BulkJobChunkMessage;
import com.example.springbootbasiclogin.util.SanitizeUtil;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.micrometer.core.instrument.MeterRegistry;
import jakarta.validation.ValidationException;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Profile;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.kafka.annotation.BackOff;
import org.springframework.kafka.annotation.DltHandler;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.kafka.annotation.RetryableTopic;
import org.springframework.kafka.retrytopic.DltStrategy;
import org.springframework.kafka.support.KafkaHeaders;
import org.springframework.messaging.handler.annotation.Header;
import org.springframework.stereotype.Component;

import java.time.Duration;

/**
 * Consumes encrypted chunked bulk-job messages from Kafka.
 * Linked to {@link KafkaCircuitBreakerBridge} via listener {@code id} for automatic pause/resume
 * when FusionAuth's Circuit Breaker opens, and transitions jobs to {@code FAILED} on DLT routing.
 */
@Slf4j
@Component
@Profile("kafka")
public class KafkaBulkJobConsumer {

    private static final Duration CHUNK_TIMEOUT = Duration.ofMinutes(2);

    private final BulkJobProcessor bulkJobProcessor;
    private final BulkJobService bulkJobService;
    private final ObjectMapper objectMapper;
    private final ObjectProvider<MeterRegistry> meterRegistryProvider;

    public KafkaBulkJobConsumer(
            BulkJobProcessor bulkJobProcessor,
            BulkJobService bulkJobService,
            ObjectMapper objectMapper,
            ObjectProvider<MeterRegistry> meterRegistryProvider) {
        this.bulkJobProcessor = bulkJobProcessor;
        this.bulkJobService = bulkJobService;
        this.objectMapper = objectMapper;
        this.meterRegistryProvider = meterRegistryProvider;
    }

    @RetryableTopic(
            attempts = "4",
            backOff = @BackOff(delay = 2000, multiplier = 2.0),
            exclude = {
                    ValidationException.class,
                    DuplicateKeyException.class,
                    IllegalArgumentException.class
            },
            dltTopicSuffix = "-dead-letter",
            dltStrategy = DltStrategy.FAIL_ON_ERROR
    )
    @KafkaListener(
            id = KafkaCircuitBreakerBridge.BULK_LISTENER_ID,
            topics = "${app.kafka.topics.bulk-jobs:bulk-jobs}",
            groupId = "${app.kafka.groups.bulk:bulk-job-group}")
    public void processBulkJobChunk(String rawPayload) throws Exception {
        if (rawPayload == null || rawPayload.isBlank()) {
            log.warn("Kafka bulk consumer received empty message, skipping");
            return;
        }
        BulkJobChunkMessage chunk = objectMapper.readValue(rawPayload, BulkJobChunkMessage.class);
        log.info("Kafka consumer received bulk job {} chunk {}/{}",
                SanitizeUtil.forLog(chunk.getJobId()), chunk.getChunkIndex() + 1, chunk.getTotalChunks());
        bulkJobProcessor.processChunk(chunk).block(CHUNK_TIMEOUT);
    }

    @DltHandler
    public void handleDlt(
            String rawPayload,
            @Header(KafkaHeaders.RECEIVED_TOPIC) String topic,
            @Header(name = KafkaHeaders.EXCEPTION_MESSAGE, required = false) String exceptionMessage) {
        String jobId = "unknown";
        try {
            if (rawPayload != null && !rawPayload.isBlank()) {
                BulkJobChunkMessage chunk = objectMapper.readValue(rawPayload, BulkJobChunkMessage.class);
                if (chunk.getJobId() != null) {
                    jobId = chunk.getJobId();
                }
            }
        } catch (Exception ignored) {
        }

        log.error("Bulk job {} routed to Dead Letter Topic ({}): {}",
                SanitizeUtil.forLog(jobId), SanitizeUtil.forLog(topic), SanitizeUtil.forLog(exceptionMessage));

        MeterRegistry registry = meterRegistryProvider.getIfAvailable();
        if (registry != null) {
            registry.counter("kafka_dlt_messages_total", "topic", topic).increment();
        }

        if (!"unknown".equals(jobId)) {
            try {
                bulkJobService.markJobFailedFromDlt(jobId,
                        exceptionMessage != null ? exceptionMessage : "Exhausted retries in " + topic)
                        .block(Duration.ofSeconds(10));
            } catch (Exception e) {
                log.error("Failed to mark DLT bulk job {} as FAILED in database: {}", SanitizeUtil.forLog(jobId), e.getMessage());
            }
        }
    }
}
