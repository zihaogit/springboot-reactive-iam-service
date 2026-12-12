package com.example.springbootbasiclogin.config;

import com.example.springbootbasiclogin.constant.AuthResponseCode;
import com.example.springbootbasiclogin.exception.CustomException;
import io.github.resilience4j.bulkhead.Bulkhead;
import io.github.resilience4j.bulkhead.BulkheadConfig;
import io.github.resilience4j.bulkhead.BulkheadRegistry;
import io.github.resilience4j.circuitbreaker.CallNotPermittedException;
import io.github.resilience4j.circuitbreaker.CircuitBreaker;
import io.github.resilience4j.circuitbreaker.CircuitBreakerConfig;
import io.github.resilience4j.circuitbreaker.CircuitBreakerRegistry;
import io.github.resilience4j.core.IntervalFunction;
import io.github.resilience4j.micrometer.tagged.TaggedBulkheadMetrics;
import io.github.resilience4j.micrometer.tagged.TaggedCircuitBreakerMetrics;
import io.github.resilience4j.micrometer.tagged.TaggedRetryMetrics;
import io.github.resilience4j.retry.Retry;
import io.github.resilience4j.retry.RetryConfig;
import io.github.resilience4j.retry.RetryRegistry;
import io.micrometer.core.instrument.MeterRegistry;
import io.netty.channel.ChannelOption;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.client.reactive.ReactorClientHttpConnector;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.reactive.function.client.WebClientRequestException;
import reactor.netty.http.client.HttpClient;
import reactor.netty.resources.ConnectionProvider;

import java.time.Duration;
import java.util.concurrent.TimeoutException;

/**
 * Configures the observed reactive WebClient and Resilience4j Circuit Breaker,
 * fail-fast SemaphoreBulkhead, and jittered Retry for FusionAuth communication.
 */
@Configuration
@Slf4j
public class FusionAuthConfig {

    public static final String FUSIONAUTH_RESILIENCE_NAME = "fusionauth";

    /**
     * Injects Spring Boot's auto-configured {@link WebClient.Builder} so HTTP client metrics
     * and OpenTelemetry trace propagation headers are applied automatically.
     */
    @Bean(name = "fusionAuthWebClient")
    public WebClient fusionAuthWebClient(
            WebClient.Builder webClientBuilder,
            ApplicationPropertiesConfig applicationProperties) {
        ConnectionProvider provider = ConnectionProvider.builder("fusionauth-pool")
                .maxConnections(100)
                .pendingAcquireTimeout(Duration.ofSeconds(5))
                .maxIdleTime(Duration.ofSeconds(30))
                .maxLifeTime(Duration.ofMinutes(5))
                .evictInBackground(Duration.ofSeconds(60))
                .metrics(true)
                .build();

        HttpClient httpClient = HttpClient.create(provider)
                .option(ChannelOption.CONNECT_TIMEOUT_MILLIS, 3000)
                .responseTimeout(Duration.ofSeconds(6));

        return webClientBuilder.clone()
                .baseUrl(applicationProperties.getAuth().getFusionauth().getBaseUrl())
                .clientConnector(new ReactorClientHttpConnector(httpClient))
                .build();
    }

    @Bean
    public CircuitBreakerRegistry circuitBreakerRegistry(
            ApplicationPropertiesConfig properties,
            ObjectProvider<MeterRegistry> meterRegistryProvider) {
        ApplicationPropertiesConfig.FusionAuthResilienceConfig cfg = properties.getAuth().getResilience().getFusionauth();

        CircuitBreakerConfig cbConfig = CircuitBreakerConfig.custom()
                .failureRateThreshold(cfg.getFailureRateThreshold())
                .slowCallRateThreshold(cfg.getSlowCallRateThreshold())
                .slowCallDurationThreshold(Duration.ofMillis(cfg.getSlowCallDurationMs()))
                .slidingWindowType(CircuitBreakerConfig.SlidingWindowType.COUNT_BASED)
                .slidingWindowSize(cfg.getSlidingWindowSize())
                .minimumNumberOfCalls(cfg.getMinimumNumberOfCalls())
                .waitDurationInOpenState(Duration.ofSeconds(cfg.getWaitDurationInOpenStateSeconds()))
                .permittedNumberOfCallsInHalfOpenState(cfg.getPermittedCallsInHalfOpenState())
                .automaticTransitionFromOpenToHalfOpenEnabled(true)
                .recordException(FusionAuthConfig::isUpstreamInfrastructureFailure)
                .ignoreException(ex -> !isUpstreamInfrastructureFailure(ex))
                .build();

        CircuitBreakerRegistry registry = CircuitBreakerRegistry.of(cbConfig);
        MeterRegistry meterRegistry = meterRegistryProvider.getIfAvailable();
        if (meterRegistry != null) {
            TaggedCircuitBreakerMetrics.ofCircuitBreakerRegistry(registry).bindTo(meterRegistry);
        }
        return registry;
    }

    @Bean
    public CircuitBreaker fusionAuthCircuitBreaker(CircuitBreakerRegistry registry) {
        CircuitBreaker cb = registry.circuitBreaker(FUSIONAUTH_RESILIENCE_NAME);
        cb.getEventPublisher().onStateTransition(event ->
                log.warn("Resilience4j CircuitBreaker [{}] state transition: {}",
                        event.getCircuitBreakerName(), event.getStateTransition()));
        return cb;
    }

    @Bean
    public BulkheadRegistry bulkheadRegistry(
            ApplicationPropertiesConfig properties,
            ObjectProvider<MeterRegistry> meterRegistryProvider) {
        ApplicationPropertiesConfig.FusionAuthResilienceConfig cfg = properties.getAuth().getResilience().getFusionauth();

        // maxWaitDuration = ZERO ensures fail-fast behavior with ZERO thread blocking on WebFlux Netty event loops
        BulkheadConfig bhConfig = BulkheadConfig.custom()
                .maxConcurrentCalls(cfg.getMaxConcurrentCalls())
                .maxWaitDuration(Duration.ZERO)
                .build();

        BulkheadRegistry registry = BulkheadRegistry.of(bhConfig);
        MeterRegistry meterRegistry = meterRegistryProvider.getIfAvailable();
        if (meterRegistry != null) {
            TaggedBulkheadMetrics.ofBulkheadRegistry(registry).bindTo(meterRegistry);
        }
        return registry;
    }

    @Bean
    public Bulkhead fusionAuthBulkhead(BulkheadRegistry registry) {
        return registry.bulkhead(FUSIONAUTH_RESILIENCE_NAME);
    }

    @Bean
    public RetryRegistry retryRegistry(
            ApplicationPropertiesConfig properties,
            ObjectProvider<MeterRegistry> meterRegistryProvider) {
        ApplicationPropertiesConfig.FusionAuthResilienceConfig cfg = properties.getAuth().getResilience().getFusionauth();

        RetryConfig retryConfig = RetryConfig.custom()
                .maxAttempts(cfg.getRetryMaxAttempts())
                .intervalFunction(IntervalFunction.ofExponentialRandomBackoff(
                        Duration.ofMillis(cfg.getRetryWaitMs()), 2.0, 0.5))
                .retryOnException(ex -> !(ex instanceof CallNotPermittedException)
                        && isUpstreamInfrastructureFailure(ex))
                .build();

        RetryRegistry registry = RetryRegistry.of(retryConfig);
        MeterRegistry meterRegistry = meterRegistryProvider.getIfAvailable();
        if (meterRegistry != null) {
            TaggedRetryMetrics.ofRetryRegistry(registry).bindTo(meterRegistry);
        }
        return registry;
    }

    @Bean
    public Retry fusionAuthReadRetry(RetryRegistry registry) {
        return registry.retry(FUSIONAUTH_RESILIENCE_NAME);
    }

    /**
     * Only infrastructure/upstream errors count toward opening the circuit breaker or retrying.
     * Business 4xx errors (bad password, duplicate email, 404) MUST NOT trip the circuit breaker.
     */
    public static boolean isUpstreamInfrastructureFailure(Throwable ex) {
        if (ex == null) {
            return false;
        }
        if (ex instanceof WebClientRequestException || ex instanceof TimeoutException) {
            return true;
        }
        if (ex instanceof CustomException ce) {
            AuthResponseCode code = ce.getAuthResponseCode();
            return code == AuthResponseCode.AUTH_000113_IDP_COMMUNICATION_ERROR
                    || code == AuthResponseCode.AUTH_000503_SERVICE_UNAVAILABLE;
        }
        return false;
    }
}
