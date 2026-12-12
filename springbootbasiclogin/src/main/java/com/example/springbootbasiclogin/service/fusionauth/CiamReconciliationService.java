package com.example.springbootbasiclogin.service.fusionauth;

import com.example.springbootbasiclogin.dto.fusionauth.FusionAuthUserProfile;
import com.example.springbootbasiclogin.entity.CiamSyncState;
import com.example.springbootbasiclogin.entity.Users;
import com.example.springbootbasiclogin.helper.RoleSyncHelper;
import com.example.springbootbasiclogin.helper.UserStubSyncHelper;
import com.example.springbootbasiclogin.repo.CiamSyncStateRepository;
import com.example.springbootbasiclogin.repo.UserRepository;
import com.example.springbootbasiclogin.service.audit.SecurityAuditService;
import com.example.springbootbasiclogin.service.auth.TokenService;
import com.example.springbootbasiclogin.util.SanitizeUtil;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.ReactiveRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Scalable CIAM drift reconciliation:
 * <ul>
 *   <li>Uses a distributed Redis lock (atomic Lua unlock) so multi-replica schedules never overlap.</li>
 *   <li>Persists watermark durably in PostgreSQL ({@code ciam_sync_state}) rather than volatile Redis.</li>
 *   <li>Queries FusionAuth by {@code lastUpdateInstant >= watermark} (Elasticsearch range query with DB fallback)
 *       and streams page-by-page without loading unbounded lists into RAM.</li>
 *   <li>Performs missed hard-delete detection against locally active linked users.</li>
 * </ul>
 */
@Service
@Slf4j
@RequiredArgsConstructor
public class CiamReconciliationService {

    private static final String SYNC_KEY = "fusionauth-users";
    private static final String DISTRIBUTED_LOCK_KEY = "lock:ciam:reconcile";
    private static final Duration LOCK_TTL = Duration.ofMinutes(10);
    private static final int PAGE_SIZE = 100;
    private static final int MAX_PAGES = 200;
    private static final int DELETE_CHECK_BATCH_SIZE = 100;
    private static final int DELETE_CHECK_MAX_BATCHES = 20;

    private static final DefaultRedisScript<Long> RELEASE_LOCK_SCRIPT = new DefaultRedisScript<>(
            """
            if redis.call('GET', KEYS[1]) == ARGV[1] then
                return redis.call('DEL', KEYS[1])
            else
                return 0
            end
            """,
            Long.class
    );

    private final FusionAuthUserService fusionAuthUserService;
    private final UserStubSyncHelper userStubSyncHelper;
    private final RoleSyncHelper roleSyncHelper;
    private final TokenService tokenService;
    private final CiamSyncStateRepository syncStateRepository;
    private final UserRepository userRepository;
    private final ReactiveRedisTemplate<String, String> redisTemplate;
    private final SecurityAuditService securityAuditService;
    private final ZoneId zoneId;

    public Mono<Map<String, Object>> reconcileRecentChanges() {
        String lockToken = UUID.randomUUID().toString();

        return redisTemplate.opsForValue()
                .setIfAbsent(DISTRIBUTED_LOCK_KEY, lockToken, LOCK_TTL)
                .defaultIfEmpty(false)
                .flatMap(acquired -> {
                    if (!Boolean.TRUE.equals(acquired)) {
                        log.info("Skipping CIAM reconciliation: another replica holds lock '{}'", DISTRIBUTED_LOCK_KEY);
                        return Mono.just(Map.<String, Object>of(
                                "status", "SKIPPED_LOCKED",
                                "job", "reconcile-ciam-users"
                        ));
                    }

                    return executeReconciliation()
                            .flatMap(result -> releaseLock(lockToken).thenReturn(result))
                            .onErrorResume(err -> releaseLock(lockToken).then(Mono.error(err)));
                });
    }

    private Mono<Map<String, Object>> executeReconciliation() {
        long fallbackWatermark = Instant.now().minus(Duration.ofHours(24)).toEpochMilli();

        return readDurableWatermark(fallbackWatermark)
                .flatMap(watermark -> {
                    AtomicInteger reconciled = new AtomicInteger(0);
                    AtomicInteger deactivated = new AtomicInteger(0);
                    AtomicLong maxInstant = new AtomicLong(watermark);

                    return streamUpdatedPages(0, watermark, reconciled, deactivated, maxInstant)
                            .then(reconcileMissedHardDeletes())
                            .flatMap(deletedCount -> {
                                long newWatermark = maxInstant.get();
                                return syncStateRepository.upsertWatermark(
                                                SYNC_KEY,
                                                newWatermark,
                                                ZonedDateTime.now(zoneId),
                                                reconciled.get())
                                        .then(securityAuditService.record(
                                                "CIAM_RECONCILIATION",
                                                "system",
                                                "reconcile-ciam-users",
                                                "SUCCESS",
                                                Map.of(
                                                        "reconciledUsers", reconciled.get(),
                                                        "deactivatedUsers", deactivated.get(),
                                                        "missedDeletesSynced", deletedCount,
                                                        "newWatermarkMillis", newWatermark)))
                                        .thenReturn(Map.<String, Object>of(
                                                "status", "SUCCESS",
                                                "job", "reconcile-ciam-users",
                                                "previousWatermarkMillis", watermark,
                                                "newWatermarkMillis", newWatermark,
                                                "reconciledUsers", reconciled.get(),
                                                "deactivatedUsers", deactivated.get(),
                                                "missedDeletesSynced", deletedCount
                                        ));
                            });
                });
    }

    private Mono<Void> streamUpdatedPages(
            int pageIndex,
            long watermark,
            AtomicInteger reconciled,
            AtomicInteger deactivated,
            AtomicLong maxInstant) {
        if (pageIndex >= MAX_PAGES) {
            return Mono.empty();
        }
        int startRow = pageIndex * PAGE_SIZE;
        return fusionAuthUserService.searchUsersUpdatedSince(watermark, startRow, PAGE_SIZE)
                .flatMap(page -> {
                    if (page.isEmpty()) {
                        return Mono.empty();
                    }
                    List<FusionAuthUserProfile> eligible = page.stream()
                            .filter(p -> p.getLastUpdateInstant() == null || p.getLastUpdateInstant() >= watermark)
                            .toList();

                    return Flux.fromIterable(eligible)
                            .concatMap(profile -> reconcileSingleProfile(profile)
                                    .doOnSuccess(v -> {
                                        reconciled.incrementAndGet();
                                        if (!profile.isActive()) {
                                            deactivated.incrementAndGet();
                                        }
                                        if (profile.getLastUpdateInstant() != null) {
                                            maxInstant.accumulateAndGet(profile.getLastUpdateInstant() + 1, Math::max);
                                        }
                                    }))
                            .then(Mono.defer(() -> {
                                if (page.size() < PAGE_SIZE) {
                                    return Mono.empty();
                                }
                                return streamUpdatedPages(pageIndex + 1, watermark, reconciled, deactivated, maxInstant);
                            }));
                });
    }

    /**
     * Detects users hard-deleted in FusionAuth whose delete webhook was missed:
     * queries local active linked users in batches and verifies presence in FusionAuth.
     */
    private Mono<Integer> reconcileMissedHardDeletes() {
        AtomicInteger syncedDeletes = new AtomicInteger(0);
        return Flux.range(0, DELETE_CHECK_MAX_BATCHES)
                .concatMap(batchIdx -> userRepository.findActiveLinkedUsers(
                                DELETE_CHECK_BATCH_SIZE, (long) batchIdx * DELETE_CHECK_BATCH_SIZE)
                        .collectList()
                        .flatMap(localBatch -> {
                            if (localBatch.isEmpty()) {
                                return Mono.just(false);
                            }
                            List<String> faIds = localBatch.stream()
                                    .map(Users::getFusionAuthUserId)
                                    .toList();
                            return fusionAuthUserService.fetchExistingIdsDirectly(faIds)
                                    .flatMap(existingInCiam -> Flux.fromIterable(localBatch)
                                            .filter(u -> !existingInCiam.contains(u.getFusionAuthUserId()))
                                            .concatMap(orphaned -> {
                                                log.warn("Reconciliation detected missed FusionAuth delete for userId={} faId={}; deactivating & revoking tokens",
                                                        orphaned.getId(), SanitizeUtil.forLog(orphaned.getFusionAuthUserId()));
                                                orphaned.setActive(false);
                                                return userRepository.save(orphaned)
                                                        .then(fusionAuthUserService.evictProfileCache(orphaned.getFusionAuthUserId()))
                                                        .then(tokenService.revokeUserTokens(orphaned))
                                                        .doOnSuccess(v -> syncedDeletes.incrementAndGet());
                                            })
                                            .then(Mono.just(localBatch.size() == DELETE_CHECK_BATCH_SIZE)));
                        }))
                .takeWhile(Boolean::booleanValue)
                .then(Mono.fromSupplier(syncedDeletes::get))
                .onErrorResume(e -> {
                    log.warn("Missed hard-delete reconciliation sweep skipped due to upstream error: {}", e.getMessage());
                    return Mono.just(syncedDeletes.get());
                });
    }

    private Mono<Void> reconcileSingleProfile(FusionAuthUserProfile profile) {
        String effectiveUsername = profile.getUsername() != null ? profile.getUsername() : profile.getEmail();
        return userStubSyncHelper.upsertStub(
                        profile.getId(),
                        effectiveUsername,
                        profile.getEmail(),
                        profile.isActive(),
                        profile.isVerified(),
                        false,
                        profile.getLastUpdateInstant())
                .flatMap(savedUser -> userStubSyncHelper.ensureRoles(
                                savedUser.getId(), profile.getRoles(), roleSyncHelper)
                        .then(profile.isActive() ? Mono.empty() : tokenService.revokeUserTokens(savedUser))
                        .then(fusionAuthUserService.evictProfileCache(profile.getId())));
    }

    private Mono<Long> readDurableWatermark(long fallback) {
        return syncStateRepository.findById(SYNC_KEY)
                .map(CiamSyncState::getWatermarkMillis)
                .defaultIfEmpty(fallback);
    }

    private Mono<Void> releaseLock(String lockToken) {
        return redisTemplate.execute(RELEASE_LOCK_SCRIPT, List.of(DISTRIBUTED_LOCK_KEY), List.of(lockToken))
                .then()
                .onErrorResume(e -> {
                    log.debug("Failed to release reconciliation lock: {}", e.getMessage());
                    return Mono.empty();
                });
    }
}
