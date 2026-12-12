package com.example.springbootbasiclogin.config;

import com.example.springbootbasiclogin.service.fusionauth.FusionAuthUserService;
import io.github.resilience4j.circuitbreaker.CircuitBreaker;
import lombok.RequiredArgsConstructor;
import org.springframework.boot.health.contributor.Health;
import org.springframework.boot.health.contributor.ReactiveHealthIndicator;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

/**
 * Reactive Actuator health indicator for FusionAuth CIAM reachability and Resilience4j Circuit Breaker state.
 * Registered under name {@code fusionAuth} to participate in the Kubernetes readiness health group.
 */
@Component("fusionAuth")
@RequiredArgsConstructor
public class FusionAuthHealthIndicator implements ReactiveHealthIndicator {

    private final FusionAuthUserService fusionAuthUserService;
    private final CircuitBreaker fusionAuthCircuitBreaker;

    @Override
    public Mono<Health> health() {
        CircuitBreaker.State cbState = fusionAuthCircuitBreaker.getState();
        if (cbState == CircuitBreaker.State.OPEN || cbState == CircuitBreaker.State.FORCED_OPEN) {
            return Mono.just(Health.down()
                    .withDetail("circuitBreakerState", cbState.name())
                    .withDetail("reason", "FusionAuth circuit breaker is OPEN")
                    .build());
        }

        return fusionAuthUserService.checkHealth()
                .map(up -> (Boolean.TRUE.equals(up) ? Health.up() : Health.down())
                        .withDetail("circuitBreakerState", cbState.name())
                        .build())
                .onErrorResume(err -> Mono.just(Health.down(err)
                        .withDetail("circuitBreakerState", cbState.name())
                        .build()));
    }
}
