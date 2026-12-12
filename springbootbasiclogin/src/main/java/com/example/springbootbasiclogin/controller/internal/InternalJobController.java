package com.example.springbootbasiclogin.controller.internal;

import com.example.springbootbasiclogin.repo.OutboxEventRepository;
import com.example.springbootbasiclogin.repo.ProcessedWebhookEventRepository;
import com.example.springbootbasiclogin.repo.RoleRepository;
import com.example.springbootbasiclogin.repo.UserRepository;
import com.example.springbootbasiclogin.service.bulk.BulkJobService;
import com.example.springbootbasiclogin.service.fusionauth.CiamReconciliationService;
import com.example.springbootbasiclogin.service.fusionauth.FusionAuthUserService;
import com.example.springbootbasiclogin.util.SanitizeUtil;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;

import java.time.Duration;
import java.time.ZonedDateTime;
import java.util.Map;

@Slf4j
@RestController
@RequestMapping("/internal/jobs")
@Validated
@RequiredArgsConstructor
public class InternalJobController {

    private final ProcessedWebhookEventRepository webhookEventRepository;
    private final OutboxEventRepository outboxEventRepository;
    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final BulkJobService bulkJobService;
    private final FusionAuthUserService fusionAuthUserService;
    private final CiamReconciliationService ciamReconciliationService;

    /**
     * Job 1: OTP expiration is managed automatically via Redis TTL.
     */
    @PostMapping("/cleanup-otps")
    public Mono<ResponseEntity<Map<String, Object>>> cleanupExpiredOtps() {
        return Mono.just(ResponseEntity.ok(Map.<String, Object>of(
                "status", "SUCCESS",
                "job", "cleanup-otps",
                "deletedRecords", 0,
                "note", "OTPs and reset tokens are managed via Redis TTL"
        )));
    }

    /**
     * Job 2: Purge processed webhook idempotency records older than 30 days.
     */
    @PostMapping("/purge-webhook-events")
    public Mono<ResponseEntity<Map<String, Object>>> purgeWebhookEvents() {
        ZonedDateTime cutoff = ZonedDateTime.now().minusDays(30);
        log.info("Job [purge-webhook-events]: purging webhook events processed before {}", cutoff);

        return webhookEventRepository.deleteEventsOlderThan(cutoff)
                .map(deletedCount -> {
                    log.info("Job [purge-webhook-events]: Purged {} old webhook event(s)", deletedCount);
                    return ResponseEntity.ok(Map.<String, Object>of(
                            "status", "SUCCESS",
                            "job", "purge-webhook-events",
                            "deletedRecords", deletedCount,
                            "cutoffTime", cutoff.toString()
                    ));
                })
                .defaultIfEmpty(ResponseEntity.ok(Map.<String, Object>of(
                        "status", "SUCCESS",
                        "job", "purge-webhook-events",
                        "deletedRecords", 0,
                        "cutoffTime", cutoff.toString()
                )));
    }

    /**
     * Job 3: Prune abandoned unverified accounts directly from FusionAuth and PostgreSQL.
     */
    @PostMapping("/cleanup-unverified-users")
    public Mono<ResponseEntity<Map<String, Object>>> cleanupUnverifiedUsers() {
        ZonedDateTime cutoff = ZonedDateTime.now().minusDays(7);
        log.info("Job [cleanup-unverified-users]: searching for unverified users created before {}", cutoff);

        return userRepository.findAbandonedUnverifiedUsers(cutoff)
                .flatMap(user -> {
                    Mono<Void> deleteInCiam = (user.getFusionAuthUserId() != null && !user.getFusionAuthUserId().isBlank())
                            ? fusionAuthUserService.deleteUser(user.getFusionAuthUserId(), true)
                                    .onErrorResume(e -> {
                                        log.warn("Job [cleanup-unverified-users]: Failed to delete FusionAuth user {}: {}",
                                                SanitizeUtil.forLog(user.getFusionAuthUserId()),
                                                SanitizeUtil.forLog(e.getMessage()));
                                        return Mono.empty();
                                    })
                            : Mono.empty();
                    log.debug("Job [cleanup-unverified-users]: purging unverified userId={}", user.getId());
                    return deleteInCiam
                            .then(roleRepository.deleteByUserId(user.getId()))
                            .then(userRepository.deleteById(user.getId()))
                            .thenReturn(user.getId());
                }, 10)
                .count()
                .map(totalDeleted -> {
                    log.info("Job [cleanup-unverified-users]: Purged {} unverified user(s)", totalDeleted);
                    return ResponseEntity.ok(Map.<String, Object>of(
                            "status", "SUCCESS",
                            "job", "cleanup-unverified-users",
                            "deletedRecords", totalDeleted,
                            "cutoffTime", cutoff.toString()
                    ));
                });
    }

    /**
     * Job 4: Sweeper/Reaper for bulk jobs stuck in PROCESSING longer than 30 minutes.
     */
    @PostMapping("/cleanup-stuck-bulk-jobs")
    public Mono<ResponseEntity<Map<String, Object>>> cleanupStuckBulkJobs() {
        Duration maxDuration = Duration.ofMinutes(30);
        log.info("Job [cleanup-stuck-bulk-jobs]: searching for jobs in PROCESSING > 30 minutes");

        return bulkJobService.cleanupStuckJobs(maxDuration)
                .map(markedCount -> {
                    log.info("Job [cleanup-stuck-bulk-jobs]: Marked {} stuck bulk job(s) as FAILED", markedCount);
                    return ResponseEntity.ok(Map.<String, Object>of(
                            "status", "SUCCESS",
                            "job", "cleanup-stuck-bulk-jobs",
                            "updatedRecords", markedCount,
                            "maxDurationMinutes", maxDuration.toMinutes()
                    ));
                })
                .defaultIfEmpty(ResponseEntity.ok(Map.<String, Object>of(
                        "status", "SUCCESS",
                        "job", "cleanup-stuck-bulk-jobs",
                        "updatedRecords", 0,
                        "maxDurationMinutes", maxDuration.toMinutes()
                )));
    }

    /**
     * Job 5: Reconciles PostgreSQL thin stubs & Redis caches with recently modified FusionAuth users.
     */
    @PostMapping("/reconcile-ciam-users")
    public Mono<ResponseEntity<Map<String, Object>>> reconcileCiamUsers() {
        log.info("Job [reconcile-ciam-users]: starting CIAM drift reconciliation");
        return ciamReconciliationService.reconcileRecentChanges()
                .map(ResponseEntity::ok);
    }

    /**
     * Job 6: Purges published Transactional Outbox events older than 7 days to prevent table bloat.
     */
    @PostMapping("/purge-outbox-events")
    public Mono<ResponseEntity<Map<String, Object>>> purgeOutboxEvents() {
        ZonedDateTime cutoff = ZonedDateTime.now().minusDays(7);
        return outboxEventRepository.purgePublishedOlderThan(cutoff)
                .defaultIfEmpty(0L)
                .map(deleted -> ResponseEntity.ok(Map.<String, Object>of(
                        "status", "SUCCESS",
                        "job", "purge-outbox-events",
                        "deletedRecords", deleted,
                        "cutoffTime", cutoff.toString()
                )));
    }
}
