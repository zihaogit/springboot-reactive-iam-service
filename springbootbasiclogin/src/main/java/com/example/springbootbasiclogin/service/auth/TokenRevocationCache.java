package com.example.springbootbasiclogin.service.auth;

import com.example.springbootbasiclogin.config.RedisConfig;
import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.data.redis.core.ReactiveRedisTemplate;
import org.springframework.data.redis.listener.ChannelTopic;
import org.springframework.data.redis.listener.ReactiveRedisMessageListenerContainer;
import org.springframework.stereotype.Component;
import reactor.core.Disposable;
import reactor.core.publisher.Mono;

import java.time.Duration;
import java.util.Locale;

/**
 * L1 in-memory Caffeine cache for JWT token revocations synchronized across pods via Redis Pub/Sub.
 * Dramatically reduces hot-path Redis load while propagating revocations sub-millisecond across replicas.
 */
@Component
@Slf4j
public class TokenRevocationCache {

    private static final String MSG_TOKEN_PREFIX = "TOKEN:";
    private static final String MSG_USER_PREFIX = "USER:";

    private final Cache<String, Boolean> revokedTokenCache = Caffeine.newBuilder()
            .maximumSize(100_000)
            .expireAfterWrite(Duration.ofSeconds(60))
            .build();

    private final Cache<String, Long> userRevocationCutoffCache = Caffeine.newBuilder()
            .maximumSize(50_000)
            .expireAfterWrite(Duration.ofSeconds(60))
            .build();

    private final ReactiveRedisTemplate<String, String> redisTemplate;
    private final ObjectProvider<ReactiveRedisMessageListenerContainer> listenerContainerProvider;
    private final ChannelTopic revocationTopic;
    private Disposable subscription;

    public TokenRevocationCache(
            ReactiveRedisTemplate<String, String> redisTemplate,
            ObjectProvider<ReactiveRedisMessageListenerContainer> listenerContainerProvider,
            ObjectProvider<ChannelTopic> revocationTopicProvider) {
        this.redisTemplate = redisTemplate;
        this.listenerContainerProvider = listenerContainerProvider;
        this.revocationTopic = revocationTopicProvider.getIfAvailable(
                () -> ChannelTopic.of(RedisConfig.REVOCATION_PUBSUB_CHANNEL));
    }

    @PostConstruct
    public void subscribeToRevocationEvents() {
        ReactiveRedisMessageListenerContainer container = listenerContainerProvider.getIfAvailable();
        if (container == null) {
            return;
        }
        try {
            this.subscription = container.receive(revocationTopic)
                    .doOnNext(message -> handlePubSubMessage(message.getMessage()))
                    .doOnError(err -> log.warn("Redis revocation Pub/Sub listener error: {}", err.getMessage()))
                    .retry()
                    .subscribe();
            log.info("Subscribed to Redis revocation Pub/Sub channel '{}'", revocationTopic.getTopic());
        } catch (Exception e) {
            log.warn("Unable to start Redis revocation Pub/Sub subscription: {}", e.getMessage());
        }
    }

    @PreDestroy
    public void shutdown() {
        if (subscription != null && !subscription.isDisposed()) {
            subscription.dispose();
        }
    }

    public Boolean isTokenExplicitlyRevoked(String tokenIdOrHash) {
        return revokedTokenCache.getIfPresent(tokenIdOrHash);
    }

    public Long getUserCutoffMillis(String normalizedSubject) {
        return userRevocationCutoffCache.getIfPresent(normalizedSubject);
    }

    public void cacheRevokedToken(String tokenIdOrHash) {
        revokedTokenCache.put(tokenIdOrHash, Boolean.TRUE);
    }

    public void cacheUserCutoff(String normalizedSubject, long cutoffMillis) {
        userRevocationCutoffCache.asMap().merge(normalizedSubject, cutoffMillis, Math::max);
    }

    public Mono<Void> publishTokenRevoked(String tokenIdOrHash) {
        cacheRevokedToken(tokenIdOrHash);
        return redisTemplate.convertAndSend(revocationTopic.getTopic(), MSG_TOKEN_PREFIX + tokenIdOrHash)
                .onErrorResume(e -> {
                    log.debug("Failed to publish token revocation event: {}", e.getMessage());
                    return Mono.just(0L);
                })
                .then();
    }

    public Mono<Void> publishUserRevoked(String subject, long cutoffMillis) {
        String normalized = normalize(subject);
        cacheUserCutoff(normalized, cutoffMillis);
        return redisTemplate.convertAndSend(revocationTopic.getTopic(), MSG_USER_PREFIX + normalized + ":" + cutoffMillis)
                .onErrorResume(e -> {
                    log.debug("Failed to publish user revocation event: {}", e.getMessage());
                    return Mono.just(0L);
                })
                .then();
    }

    void handlePubSubMessage(String payload) {
        if (payload == null || payload.isBlank()) {
            return;
        }
        if (payload.startsWith(MSG_TOKEN_PREFIX)) {
            String key = payload.substring(MSG_TOKEN_PREFIX.length());
            if (!key.isBlank()) {
                revokedTokenCache.put(key, Boolean.TRUE);
            }
        } else if (payload.startsWith(MSG_USER_PREFIX)) {
            String rest = payload.substring(MSG_USER_PREFIX.length());
            int lastColon = rest.lastIndexOf(':');
            if (lastColon > 0 && lastColon < rest.length() - 1) {
                String subject = rest.substring(0, lastColon);
                try {
                    long cutoff = Long.parseLong(rest.substring(lastColon + 1));
                    cacheUserCutoff(subject, cutoff);
                } catch (NumberFormatException ignored) {
                    userRevocationCutoffCache.invalidate(subject);
                }
            }
        }
    }

    public void clearAll() {
        revokedTokenCache.invalidateAll();
        userRevocationCutoffCache.invalidateAll();
    }

    public static String normalize(String subject) {
        return subject == null ? "" : subject.toLowerCase(Locale.ROOT).trim();
    }
}
