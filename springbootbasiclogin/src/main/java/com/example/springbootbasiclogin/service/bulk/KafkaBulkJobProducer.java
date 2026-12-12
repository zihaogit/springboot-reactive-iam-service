package com.example.springbootbasiclogin.service.bulk;

import com.example.springbootbasiclogin.dto.bulk.BulkJobChunkMessage;
import com.example.springbootbasiclogin.dto.bulk.BulkRegisterRequest;
import com.example.springbootbasiclogin.service.crypto.PayloadCryptoService;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Profile;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.util.ArrayList;
import java.util.List;

/**
 * Direct Kafka producer fallback (used when {@code auth.outbox.enabled=false}).
 * Always encrypts user passwords with AES-256-GCM before publishing to Kafka.
 */
@Slf4j
@Component
@Profile("kafka")
@RequiredArgsConstructor
public class KafkaBulkJobProducer implements BulkJobProducer {

    private final KafkaTemplate<String, String> kafkaTemplate;
    private final PayloadCryptoService payloadCryptoService;
    private final ObjectMapper objectMapper;

    @Value("${app.kafka.topics.bulk-jobs:bulk-jobs}")
    private String bulkJobsTopic;

    @Value("${auth.bulk.chunk-size:25}")
    private int chunkSize;

    @Override
    public Mono<Void> sendJob(String jobId, BulkRegisterRequest request, String submittedBy) {
        return Mono.defer(() -> {
            var records = request.getRecords() != null ? request.getRecords() : List.<com.example.springbootbasiclogin.dto.bulk.BulkRegisterItem>of();
            boolean continueOnError = request.getOptions() == null || request.getOptions().isContinueOnError();
            int size = Math.max(chunkSize, 1);
            int totalChunks = Math.max(1, (int) Math.ceil((double) records.size() / size));

            List<BulkJobChunkMessage> chunks = new ArrayList<>(totalChunks);
            for (int c = 0; c < totalChunks; c++) {
                int start = c * size;
                int end = Math.min(start + size, records.size());
                List<BulkJobChunkMessage.EncryptedBulkItem> encItems = new ArrayList<>(end - start);
                for (int i = start; i < end; i++) {
                    var item = records.get(i);
                    encItems.add(BulkJobChunkMessage.EncryptedBulkItem.builder()
                            .recordIndex(i)
                            .clientRefId(item.getClientRefId())
                            .username(item.getUsername())
                            .email(item.getEmail())
                            .encryptedPassword(payloadCryptoService.encrypt(item.getPassword()))
                            .build());
                }
                chunks.add(BulkJobChunkMessage.builder()
                        .jobId(jobId)
                        .chunkIndex(c)
                        .totalChunks(totalChunks)
                        .continueOnError(continueOnError)
                        .submittedBy(submittedBy)
                        .items(encItems)
                        .build());
            }

            return Flux.fromIterable(chunks)
                    .concatMap(chunk -> {
                        try {
                            String json = objectMapper.writeValueAsString(chunk);
                            String key = jobId + ":" + chunk.getChunkIndex();
                            return Mono.fromFuture(kafkaTemplate.send(bulkJobsTopic, key, json)).then();
                        } catch (Exception e) {
                            return Mono.error(e);
                        }
                    })
                    .then();
        });
    }
}
