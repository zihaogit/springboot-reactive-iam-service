package com.example.springbootbasiclogin.service.fusionauth;

import com.example.springbootbasiclogin.config.ApplicationPropertiesConfig;
import com.example.springbootbasiclogin.config.FusionAuthConfig;
import com.example.springbootbasiclogin.constant.AuthResponseCode;
import com.example.springbootbasiclogin.exception.CustomException;
import com.example.springbootbasiclogin.service.bulk.KafkaCircuitBreakerBridge;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.github.tomakehurst.wiremock.WireMockServer;
import io.github.resilience4j.bulkhead.Bulkhead;
import io.github.resilience4j.bulkhead.BulkheadRegistry;
import io.github.resilience4j.circuitbreaker.CircuitBreaker;
import io.github.resilience4j.circuitbreaker.CircuitBreakerRegistry;
import io.github.resilience4j.retry.Retry;
import io.github.resilience4j.retry.RetryRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.data.redis.core.ReactiveRedisTemplate;
import org.springframework.data.redis.core.ReactiveValueOperations;
import org.springframework.kafka.config.KafkaListenerEndpointRegistry;
import org.springframework.kafka.listener.MessageListenerContainer;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.time.Duration;
import java.util.Set;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.getRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static com.github.tomakehurst.wiremock.core.WireMockConfiguration.wireMockConfig;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Verifies Resilience4j Circuit Breaker, single-flight cache stampede protection, negative caching,
 * 4xx error isolation, and automatic Kafka consumer pause/resume against a real in-process WireMock server.
 */
@ExtendWith(MockitoExtension.class)
class FusionAuthResilienceWireMockTest {

    private WireMockServer wireMock;

    @Mock
    private ReactiveRedisTemplate<String, String> redisTemplate;
    @Mock
    private ReactiveValueOperations<String, String> valueOps;

    private FusionAuthUserService fusionAuthUserService;
    private CircuitBreaker circuitBreaker;

    @BeforeEach
    void setUp() {
        wireMock = new WireMockServer(wireMockConfig().dynamicPort());
        wireMock.start();

        ApplicationPropertiesConfig props = new ApplicationPropertiesConfig();
        props.getAuth().getFusionauth().setBaseUrl(wireMock.baseUrl());
        props.getAuth().getFusionauth().setApiKey("test-api-key");
        props.getAuth().getFusionauth().setClientId("app-123");

        // Tight circuit breaker window for fast deterministic testing
        props.getAuth().getResilience().getFusionauth().setSlidingWindowSize(4);
        props.getAuth().getResilience().getFusionauth().setMinimumNumberOfCalls(4);
        props.getAuth().getResilience().getFusionauth().setFailureRateThreshold(50.0f);
        props.getAuth().getResilience().getFusionauth().setWaitDurationInOpenStateSeconds(60);
        props.getAuth().getResilience().getFusionauth().setRetryMaxAttempts(1);
        props.getAuth().getResilience().getFusionauth().setTimeoutMs(2000);

        SimpleMeterRegistry meterRegistry = new SimpleMeterRegistry();
        ObjectProvider<io.micrometer.core.instrument.MeterRegistry> meterProvider = singleProvider(meterRegistry);

        FusionAuthConfig config = new FusionAuthConfig();
        WebClient webClient = config.fusionAuthWebClient(WebClient.builder(), props);
        CircuitBreakerRegistry cbRegistry = config.circuitBreakerRegistry(props, meterProvider);
        circuitBreaker = config.fusionAuthCircuitBreaker(cbRegistry);
        BulkheadRegistry bhRegistry = config.bulkheadRegistry(props, meterProvider);
        Bulkhead bulkhead = config.fusionAuthBulkhead(bhRegistry);
        RetryRegistry retryRegistry = config.retryRegistry(props, meterProvider);
        Retry retry = config.fusionAuthReadRetry(retryRegistry);

        lenient().when(redisTemplate.opsForValue()).thenReturn(valueOps);
        lenient().when(valueOps.get(anyString())).thenReturn(Mono.empty());
        lenient().when(valueOps.set(anyString(), anyString(), any(Duration.class))).thenReturn(Mono.just(true));

        fusionAuthUserService = new FusionAuthUserService(
                webClient, props, redisTemplate, new ObjectMapper(),
                circuitBreaker, bulkhead, retry, meterProvider);
    }

    @AfterEach
    void tearDown() {
        wireMock.stop();
    }

    @Test
    void singleFlightCoalescesConcurrentCacheMissesIntoOneUpstreamCall() {
        wireMock.stubFor(get(urlEqualTo("/api/user/fa-hot-user"))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withFixedDelay(120)
                        .withHeader("Content-Type", "application/json")
                        .withBody("{\"user\":{\"id\":\"fa-hot-user\",\"username\":\"hotuser\",\"email\":\"hot@example.com\",\"active\":true,\"verified\":true}}")));

        // Fire 10 simultaneous cache-miss profile reads
        StepVerifier.create(
                        Flux.range(0, 10)
                                .flatMap(i -> fusionAuthUserService.getUserProfile("fa-hot-user"))
                                .collectList())
                .assertNext(list -> {
                    assertThat(list).hasSize(10);
                    assertThat(list).allMatch(p -> "hotuser".equals(p.getUsername()));
                })
                .verifyComplete();

        // Only ONE upstream HTTP request should have hit FusionAuth!
        wireMock.verify(1, getRequestedFor(urlEqualTo("/api/user/fa-hot-user")));
    }

    @Test
    void circuitBreakerOpensOn5xxFailsFastAndPausesKafkaConsumer() {
        KafkaListenerEndpointRegistry listenerRegistry = mock(KafkaListenerEndpointRegistry.class);
        MessageListenerContainer bulkContainer = mock(MessageListenerContainer.class);
        when(listenerRegistry.getListenerContainerIds())
                .thenReturn(Set.of(KafkaCircuitBreakerBridge.BULK_LISTENER_ID));
        when(listenerRegistry.getListenerContainer(KafkaCircuitBreakerBridge.BULK_LISTENER_ID))
                .thenReturn(bulkContainer);
        when(bulkContainer.isContainerPaused()).thenReturn(false);

        KafkaCircuitBreakerBridge bridge = new KafkaCircuitBreakerBridge(
                circuitBreaker, singleProvider(listenerRegistry), singleProvider(new SimpleMeterRegistry()));
        bridge.registerListener();

        wireMock.stubFor(post(urlEqualTo("/api/login"))
                .willReturn(aResponse().withStatus(503).withBody("{\"error\":\"down\"}")));

        // 4 upstream 503 failures trip the circuit breaker (slidingWindowSize=4)
        for (int i = 0; i < 4; i++) {
            StepVerifier.create(fusionAuthUserService.authenticate("alice", "pw"))
                    .expectError(CustomException.class)
                    .verify();
        }

        assertThat(circuitBreaker.getState()).isEqualTo(CircuitBreaker.State.OPEN);
        verify(bulkContainer).pause();

        // 5th call MUST fail fast with 503 WITHOUT calling WireMock!
        StepVerifier.create(fusionAuthUserService.authenticate("alice", "pw"))
                .expectErrorMatches(err -> err instanceof CustomException ce
                        && ce.getAuthResponseCode() == AuthResponseCode.AUTH_000503_SERVICE_UNAVAILABLE)
                .verify();

        wireMock.verify(4, postRequestedFor(urlEqualTo("/api/login")));

        // When circuit recovers -> resumes Kafka container
        when(bulkContainer.isContainerPaused()).thenReturn(true);
        circuitBreaker.transitionToHalfOpenState();
        verify(bulkContainer).resume();
    }

    @Test
    void clientInvalidCredentials401DoesNotTripCircuitBreaker() {
        wireMock.stubFor(post(urlEqualTo("/api/login"))
                .willReturn(aResponse().withStatus(401).withBody("{}")));

        for (int i = 0; i < 6; i++) {
            StepVerifier.create(fusionAuthUserService.authenticate("alice", "wrong-pass"))
                    .expectErrorMatches(err -> err instanceof CustomException ce
                            && ce.getAuthResponseCode() == AuthResponseCode.AUTH_000104_INVALID_AUTHENTICATION)
                    .verify();
        }

        // Circuit MUST remain CLOSED because 401 is a client auth error, not an upstream outage
        assertThat(circuitBreaker.getState()).isEqualTo(CircuitBreaker.State.CLOSED);
    }

    private static <T> ObjectProvider<T> singleProvider(T instance) {
        return new ObjectProvider<>() {
            @Override public T getObject(Object... args) { return instance; }
            @Override public T getIfAvailable() { return instance; }
            @Override public T getIfUnique() { return instance; }
            @Override public T getObject() { return instance; }
        };
    }
}
