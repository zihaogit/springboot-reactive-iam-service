package com.example.springbootbasiclogin.service.auth;

import com.example.springbootbasiclogin.config.ApplicationPropertiesConfig;
import com.example.springbootbasiclogin.constant.AuthResponseCode;
import com.example.springbootbasiclogin.dto.auth.RefreshTokenRequest;
import com.example.springbootbasiclogin.entity.Roles;
import com.example.springbootbasiclogin.entity.Users;
import com.example.springbootbasiclogin.exception.CustomException;
import com.example.springbootbasiclogin.repo.RoleRepository;
import com.example.springbootbasiclogin.repo.UserRepository;
import com.example.springbootbasiclogin.service.audit.SecurityAuditService;
import com.example.springbootbasiclogin.service.jwt.JwtService;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.data.redis.core.ReactiveRedisTemplate;
import org.springframework.data.redis.core.ReactiveValueOperations;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class TokenServiceTest {

    @Mock
    private UserRepository userRepository;
    @Mock
    private RoleRepository roleRepository;
    @Mock
    private ReactiveRedisTemplate<String, String> redisTemplate;
    @Mock
    private ReactiveValueOperations<String, String> valueOps;
    @Mock
    private SecurityAuditService securityAuditService;

    private JwtService jwtService;
    private TokenRevocationCache revocationCache;
    private SimpleMeterRegistry meterRegistry;
    private TokenService tokenService;

    @BeforeEach
    void setUp() {
        ApplicationPropertiesConfig props = new ApplicationPropertiesConfig();
        props.getAuth().getJwt().setSecret("super-secret-signing-key-with-at-least-32-bytes!");
        props.getAuth().getJwt().setAlgorithm("RS256");
        props.getAuth().getJwt().setIssuer("iam-test");
        props.getAuth().getJwt().setAudience("iam-clients");
        props.getAuth().getJwt().setAccessTokenTtl(Duration.ofMinutes(15));
        props.getAuth().getJwt().setRefreshTokenTtl(Duration.ofHours(24));

        jwtService = new JwtService(props);
        meterRegistry = new SimpleMeterRegistry();

        lenient().when(redisTemplate.opsForValue()).thenReturn(valueOps);
        lenient().when(redisTemplate.convertAndSend(anyString(), anyString())).thenReturn(Mono.just(1L));
        lenient().when(securityAuditService.record(any(), any(), any(), any(), any())).thenReturn(Mono.empty());

        ObjectProvider<io.micrometer.core.instrument.MeterRegistry> meterProvider = new SimpleProvider<>(meterRegistry);
        revocationCache = new TokenRevocationCache(redisTemplate, new SimpleProvider<>(null), new SimpleProvider<>(null));
        tokenService = new TokenService(
                userRepository, roleRepository, jwtService, props,
                redisTemplate, revocationCache, securityAuditService, meterProvider);
    }

    @Test
    void usesSingleRttMgetAndL1CachePubSubForRevocation() {
        when(valueOps.multiGet(anyList())).thenReturn(Mono.just(Arrays.asList(null, null)));

        StepVerifier.create(tokenService.isTokenRevoked("raw-token", "fa-user-1", Instant.now(), "jti-1"))
                .expectNext(false)
                .verifyComplete();

        // Simulate another pod publishing revocation via Redis Pub/Sub
        revocationCache.handlePubSubMessage("TOKEN:jti-1");

        // Second lookup is served straight from L1 Caffeine (zero additional Redis calls!)
        StepVerifier.create(tokenService.isTokenRevoked("raw-token", "fa-user-1", Instant.now(), "jti-1"))
                .expectNext(true)
                .verifyComplete();

        verify(redisTemplate, never()).hasKey(anyString());
    }

    @Test
    void detectsRefreshTokenReuseAndRevokesEntireFamilyAndUser() {
        Users user = new Users();
        user.setId(7);
        user.setFusionAuthUserId("fa-user-7");
        user.setUsername("bob");
        user.setActive(true);
        user.setVerified(true);

        Roles role = new Roles();
        role.setUserId(7);
        role.setRole("USER");

        String refreshJwt = jwtService.generateRefreshToken(user, "family-abc");

        when(redisTemplate.hasKey("token:family:revoked:family-abc")).thenReturn(Mono.just(false));
        when(valueOps.multiGet(anyList())).thenReturn(Mono.just(Arrays.asList(null, null)));
        when(valueOps.set(anyString(), anyString(), any(Duration.class))).thenReturn(Mono.just(true));
        when(userRepository.findByFusionAuthUserId("fa-user-7")).thenReturn(Mono.just(user));
        when(roleRepository.findByUserId(7)).thenReturn(Flux.just(role));

        // 1st refresh succeeds (SETNX claims single-use rotation)
        when(valueOps.setIfAbsent(contains("token:refresh:used:"), eq("family-abc"), any(Duration.class)))
                .thenReturn(Mono.just(true));

        StepVerifier.create(tokenService.refreshToken(new RefreshTokenRequest(refreshJwt)))
                .assertNext(resp -> {
                    assertThat(resp.getAccessToken()).isNotBlank();
                    assertThat(resp.getRefreshToken()).isNotBlank();
                    assertThat(JwtService.extractFamilyId(jwtService.parseAndValidateToken(resp.getRefreshToken())))
                            .isEqualTo("family-abc");
                })
                .verifyComplete();

        // Sequential replay on the SAME pod WITHOUT clearing L1 cache must still reach SETNX reuse detection
        when(valueOps.setIfAbsent(contains("token:refresh:used:"), eq("family-abc"), any(Duration.class)))
                .thenReturn(Mono.just(false));

        StepVerifier.create(tokenService.refreshToken(new RefreshTokenRequest(refreshJwt)))
                .expectErrorMatches(err -> err instanceof CustomException ce
                        && ce.getAuthResponseCode() == AuthResponseCode.AUTH_000115_INVALID_REFRESH_TOKEN)
                .verify();

        // Normal rotation must NOT put the refresh jti in token:revoked:hash (would mask sequential replay)
        verify(valueOps, never()).set(contains("token:revoked:hash:"), anyString(), any(Duration.class));
        // Family AND user tokens must be revoked, metric incremented, and security audit logged
        verify(valueOps).set(eq("token:family:revoked:family-abc"), eq("1"), any(Duration.class));
        verify(valueOps).set(eq("token:revoked:user:fa-user-7"), anyString(), any(Duration.class));
        verify(securityAuditService).record(eq("REFRESH_TOKEN_REUSE_DETECTED"), eq("fa-user-7"), eq("bob"), eq("REVOKED_ALL_SESSIONS"), any());
        assertThat(meterRegistry.counter("auth_refresh_reuse_detected_total").count()).isEqualTo(1.0);
    }

    private record SimpleProvider<T>(T value) implements ObjectProvider<T> {
        @Override public T getObject(Object... args) { return value; }
        @Override public T getIfAvailable() { return value; }
        @Override public T getIfUnique() { return value; }
        @Override public T getObject() { return value; }
    }
}
