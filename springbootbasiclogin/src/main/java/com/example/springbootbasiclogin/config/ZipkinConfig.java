package com.example.springbootbasiclogin.config;

import io.micrometer.observation.ObservationPredicate;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.server.reactive.observation.ServerRequestObservationContext;

/**
 * Tracing and Micrometer Observation configuration (OpenTelemetry + OTLP / Zipkin).
 * Excludes Actuator scrape/probe requests from tracing noise.
 */
@Configuration
public class ZipkinConfig {

    @Bean
    public ObservationPredicate noActuatorObservationPredicate() {
        return (name, context) -> {
            if (context instanceof ServerRequestObservationContext serverContext) {
                return !serverContext.getCarrier().getPath().value().startsWith("/actuator");
            }
            return true;
        };
    }
}
