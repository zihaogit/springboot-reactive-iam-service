package com.example.springbootbasiclogin.dto.bulk;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.List;

/**
 * Chunked Kafka message envelope for bulk user registration.
 * Passwords are NEVER placed in plaintext in Kafka: each record carries an AES-256-GCM
 * encrypted password string decrypted only in-memory inside the consumer worker.
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class BulkJobChunkMessage {

    private String jobId;
    private int chunkIndex;
    private int totalChunks;
    private boolean continueOnError;
    private String submittedBy;
    private List<EncryptedBulkItem> items;

    @Data
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    public static class EncryptedBulkItem {
        private int recordIndex;
        private String clientRefId;
        private String username;
        private String email;
        private String encryptedPassword;
    }
}
