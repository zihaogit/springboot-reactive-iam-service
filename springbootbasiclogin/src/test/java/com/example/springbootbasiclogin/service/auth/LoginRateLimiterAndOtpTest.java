package com.example.springbootbasiclogin.service.auth;

import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.data.redis.core.ReactiveRedisTemplate;
import org.springframework.data.redis.core.ReactiveValueOperations;
import org.springframework.data.redis.core.script.RedisScript;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.time.Duration;
import java.util.Arrays;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class LoginRateLimiterAndOtpTest {

    @Mock
    private ReactiveRedisTemplate<String, String> redisTemplate;
    @Mock
    private ReactiveValueOperations<String, String> valueOps;

    private LoginRateLimiterService rateLimiterService;
    private OtpRedisServiceImpl otpRedisService;

    @BeforeEach
    void setUp() {
        lenient().when(redisTemplate.opsForValue()).thenReturn(valueOps);
        SimpleMeterRegistry registry = new SimpleMeterRegistry();
        ObjectProvider<io.micrometer.core.instrument.MeterRegistry> provider = new ObjectProvider<>() {
            @Override public io.micrometer.core.instrument.MeterRegistry getObject(Object... args) { return registry; }
            @Override public io.micrometer.core.instrument.MeterRegistry getIfAvailable() { return registry; }
            @Override public io.micrometer.core.instrument.MeterRegistry getIfUnique() { return registry; }
            @Override public io.micrometer.core.instrument.MeterRegistry getObject() { return registry; }
        };
        rateLimiterService = new LoginRateLimiterService(redisTemplate, provider);
        otpRedisService = new OtpRedisServiceImpl(redisTemplate);
    }

    @Test
    @SuppressWarnings("unchecked")
    void loginRateLimiterUsesAtomicLuaAndChecksUserAndIp() {
        when(redisTemplate.execute(any(RedisScript.class), anyList(), anyList()))
                .thenReturn(Flux.just(1L));

        StepVerifier.create(rateLimiterService.recordFailedAttempt("alice", "192.168.1.50"))
                .verifyComplete();

        when(valueOps.multiGet(anyList())).thenReturn(Mono.just(Arrays.asList("2", "25")));
        StepVerifier.create(rateLimiterService.isLocked("alice", "192.168.1.50"))
                .expectNext(true) // IP exceeded 25 failed attempts
                .verifyComplete();

        when(redisTemplate.execute(any(RedisScript.class), anyList(), anyList()))
                .thenReturn(Flux.just(101L));
        StepVerifier.create(rateLimiterService.isAllowed("webhook", "fusionauth", 100, Duration.ofSeconds(60)))
                .expectNext(false)
                .verifyComplete();
    }

    @Test
    void otpServiceHashesResetTokenAndRejectsUnscopedOtp() {
        when(valueOps.set(anyString(), anyString(), any(Duration.class))).thenReturn(Mono.just(true));

        String rawResetToken = "secret-reset-token-uuid-9999";
        StepVerifier.create(otpRedisService.savePasswordResetToken(rawResetToken, 42, Duration.ofMinutes(15)))
                .expectNext(true)
                .verifyComplete();

        ArgumentCaptor<String> keyCaptor = ArgumentCaptor.forClass(String.class);
        verify(valueOps).set(keyCaptor.capture(), anyString(), any(Duration.class));
        assertThat(keyCaptor.getValue()).startsWith("token:reset:sha256:");
        assertThat(keyCaptor.getValue()).doesNotContain(rawResetToken);

        // Email-less OTP verification is rejected (eliminates 6-digit global OTP collisions & brute-force)
        StepVerifier.create(otpRedisService.getAndEvictVerificationOtp(123456))
                .verifyComplete();
    }
}
