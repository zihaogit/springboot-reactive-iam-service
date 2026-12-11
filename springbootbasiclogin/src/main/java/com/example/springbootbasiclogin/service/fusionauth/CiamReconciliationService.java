package com.example.springbootbasiclogin.service.fusionauth;

import com.example.springbootbasiclogin.dto.fusionauth.FusionAuthUserProfile;
import com.example.springbootbasiclogin.helper.RoleSyncHelper;
import com.example.springbootbasiclogin.helper.UserStubSyncHelper;
import com.example.springbootbasiclogin.service.auth.TokenService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.ReactiveRedisTemplate;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Reconciles PostgreSQL thin stubs and Redis caches against FusionAuth for users updated
 * recently, acting as a drift safety net if any webhook was missed during downtime.
 */
@Service
@Slf4j
@RequiredArgsConstructor
public class CiamReconciliationService {

    private static final String WATERMARK_KEY = "ciam:reconcile:last_watermark";
    private static final int PAGE_SIZE = 100;
    private static final int MAX_PAGES = 50;

    private final FusionAuthUserService fusionAuthUserService;
    private final UserStubSyncHelper userStubSyncHelper;
    private final RoleSyncHelper roleSyncHelper;
    private final TokenService tokenService;
    private final ReactiveRedisTemplate<String, String> redisTemplate;

    public Mono<Map<String, Object>> reconcileRecentChanges() {
        long fallbackWatermark = Instant.now().minus(Duration.ofHours(24)).toEpochMilli();

        return readWatermark(fallbackWatermark)
                .flatMap(watermark -> fetchUpdatedProfiles(watermark)
                        .flatMap(profiles -> {
                            AtomicInteger reconciled = new AtomicInteger(0);
                            AtomicInteger deactivated = new AtomicInteger(0);
                            AtomicLong maxInstant = new AtomicLong(watermark);

                            return Flux.fromIterable(profiles)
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
                                        long newWatermark = maxInstant.get();
                                        return saveWatermark(newWatermark)
                                                .thenReturn(Map.<String, Object>of(
                                                        "status", "SUCCESS",
                                                        "job", "reconcile-ciam-users",
                                                        "previousWatermarkMillis", watermark,
                                                        "newWatermarkMillis", newWatermark,
                                                        "reconciledUsers", reconciled.get(),
                                                        "deactivatedUsers", deactivated.get()
                                                ));
                                    }));
                        }));
    }

    private Mono<List<FusionAuthUserProfile>> fetchUpdatedProfiles(long watermark) {
        return fetchPageRecursive(0, watermark, new ArrayList<>());
    }

    private Mono<List<FusionAuthUserProfile>> fetchPageRecursive(
            int pageIndex, long watermark, List<FusionAuthUserProfile> accumulator) {
        if (pageIndex >= MAX_PAGES) {
            return Mono.just(accumulator);
        }
        int startRow = pageIndex * PAGE_SIZE;
        return fusionAuthUserService.searchUsersForReconciliation(startRow, PAGE_SIZE)
                .flatMap(page -> {
                    if (page.isEmpty()) {
                        return Mono.just(accumulator);
                    }
                    for (FusionAuthUserProfile p : page) {
                        Long updatedAt = p.getLastUpdateInstant();
                        if (updatedAt == null || updatedAt >= watermark) {
                            accumulator.add(p);
                        }
                    }
                    if (page.size() < PAGE_SIZE) {
                        return Mono.just(accumulator);
                    }
                    return fetchPageRecursive(pageIndex + 1, watermark, accumulator);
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
                        false)
                .flatMap(savedUser -> userStubSyncHelper.ensureRoles(
                                savedUser.getId(), profile.getRoles(), roleSyncHelper)
                        .then(profile.isActive() ? Mono.empty() : tokenService.revokeUserTokens(savedUser))
                        .then(fusionAuthUserService.evictProfileCache(profile.getId())));
    }

    private Mono<Long> readWatermark(long fallback) {
        return redisTemplate.opsForValue().get(WATERMARK_KEY)
                .map(val -> {
                    try {
                        return Long.parseLong(val);
                    } catch (NumberFormatException e) {
                        return fallback;
                    }
                })
                .onErrorReturn(fallback)
                .defaultIfEmpty(fallback);
    }

    private Mono<Void> saveWatermark(long watermark) {
        return redisTemplate.opsForValue().set(WATERMARK_KEY, String.valueOf(watermark))
                .onErrorResume(e -> {
                    log.warn("Failed to persist reconciliation watermark: {}", e.getMessage());
                    return Mono.just(false);
                })
                .then();
    }
}
