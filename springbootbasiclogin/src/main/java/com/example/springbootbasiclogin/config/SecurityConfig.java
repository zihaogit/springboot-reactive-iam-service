package com.example.springbootbasiclogin.config;

import com.example.springbootbasiclogin.constant.AuthResponseCode;
import com.example.springbootbasiclogin.dto.exception.ErrorResponse;
import com.example.springbootbasiclogin.service.auth.AuthCookieService;
import com.example.springbootbasiclogin.service.auth.TokenService;
import com.example.springbootbasiclogin.service.jwt.JwtService;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.tracing.Tracer;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.method.configuration.EnableReactiveMethodSecurity;
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity;
import org.springframework.security.config.web.server.SecurityWebFiltersOrder;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.web.server.SecurityWebFilterChain;
import org.springframework.security.web.server.context.NoOpServerSecurityContextRepository;
import org.springframework.security.web.server.header.XFrameOptionsServerHttpHeadersWriter;
import org.springframework.security.web.server.util.matcher.ServerWebExchangeMatcher;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.reactive.CorsConfigurationSource;
import org.springframework.web.cors.reactive.UrlBasedCorsConfigurationSource;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;

@Configuration
@EnableWebFluxSecurity
@EnableReactiveMethodSecurity
@Slf4j
public class SecurityConfig {

    private final JwtService jwtService;
    private final AuthCookieService authCookieService;
    private final TokenService tokenService;
    private final ApplicationPropertiesConfig applicationProperties;
    private final ObjectMapper objectMapper;
    private final ObjectProvider<Tracer> tracerProvider;
    private final ObjectProvider<MeterRegistry> meterRegistryProvider;
    private final int serverPort;
    private final int managementPort;

    @Autowired
    public SecurityConfig(
            JwtService jwtService,
            AuthCookieService authCookieService,
            TokenService tokenService,
            ApplicationPropertiesConfig applicationProperties,
            ObjectMapper objectMapper,
            ObjectProvider<Tracer> tracerProvider,
            ObjectProvider<MeterRegistry> meterRegistryProvider,
            @Value("${server.port:8080}") int serverPort,
            @Value("${management.server.port:8081}") int managementPort) {
        this.jwtService = jwtService;
        this.authCookieService = authCookieService;
        this.tokenService = tokenService;
        this.applicationProperties = applicationProperties;
        this.objectMapper = objectMapper;
        this.tracerProvider = tracerProvider;
        this.meterRegistryProvider = meterRegistryProvider;
        this.serverPort = serverPort;
        this.managementPort = managementPort;
    }

    public SecurityConfig(
            JwtService jwtService,
            AuthCookieService authCookieService,
            TokenService tokenService,
            ApplicationPropertiesConfig applicationProperties,
            ObjectMapper objectMapper,
            ObjectProvider<Tracer> tracerProvider,
            ObjectProvider<MeterRegistry> meterRegistryProvider) {
        this(jwtService, authCookieService, tokenService, applicationProperties,
                objectMapper, tracerProvider, meterRegistryProvider, 8080, 8081);
    }

    @Bean
    public CorsConfigurationSource corsConfigurationSource() {
        CorsConfiguration configuration = new CorsConfiguration();
        List<String> origins = applicationProperties.getApp().getAllowedOrigins();
        if (origins == null || origins.isEmpty()) {
            origins = List.of(applicationProperties.getApp().getBaseUrl());
        }
        configuration.setAllowedOrigins(origins);
        configuration.setAllowedMethods(Arrays.asList("GET", "POST", "PUT", "DELETE", "OPTIONS", "HEAD", "PATCH"));
        configuration.setAllowedHeaders(
                Arrays.asList("Authorization", "Content-Type", "Accept", "X-Requested-With", "Origin", "X-Idempotency-Key"));
        configuration.setAllowCredentials(true);
        configuration.setMaxAge(3600L);

        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", configuration);
        return source;
    }

    private Mono<Void> writeSecurityError(ServerWebExchange exchange, HttpStatus status, String code, String message) {
        if (exchange == null) {
            return Mono.empty();
        }

        exchange.getResponse().setStatusCode(status);
        exchange.getResponse().getHeaders().setContentType(MediaType.APPLICATION_JSON);

        Tracer tracer = tracerProvider.getIfAvailable();
        MeterRegistry meterRegistry = meterRegistryProvider.getIfAvailable();

        String traceId = (tracer != null && tracer.currentSpan() != null && tracer.currentSpan().context() != null)
                ? tracer.currentSpan().context().traceId()
                : (exchange.getAttribute(TraceIdWebFilter.TRACE_ID_ATTRIBUTE) != null)
                        ? exchange.getAttribute(TraceIdWebFilter.TRACE_ID_ATTRIBUTE).toString()
                        : "N/A";

        if (tracer != null && tracer.currentSpan() != null) {
            tracer.currentSpan().tag("error.code", code);
            tracer.currentSpan().tag("error.status", String.valueOf(status.value()));
        }

        if (meterRegistry != null) {
            meterRegistry.counter("auth_errors_total", "code", code, "status", String.valueOf(status.value()))
                    .increment();
        }

        ErrorResponse errorResponse = ErrorResponse.builder()
                .resultCode(code)
                .resultMsg(message)
                .traceId(traceId)
                .build();

        byte[] bytes;
        try {
            bytes = objectMapper.writeValueAsBytes(errorResponse);
        } catch (JsonProcessingException e) {
            log.error("Failed to serialize security error response: {}", e.getMessage(), e);
            bytes = ("{\"resultCode\":\"" + code + "\",\"resultMsg\":\"" + message + "\",\"traceId\":\"" + traceId
                    + "\"}").getBytes(StandardCharsets.UTF_8);
        }

        return exchange.getResponse().writeWith(Mono.just(exchange.getResponse().bufferFactory().wrap(bytes)));
    }

    @Bean
    public SecurityWebFilterChain securityWebFilterChain(ServerHttpSecurity http) {
        // Instantiate directly (not as a global @Component WebFilter) so it executes exactly once per request
        JwtAuthenticationWebFilter jwtAuthenticationWebFilter = new JwtAuthenticationWebFilter(
                jwtService, authCookieService, tokenService, applicationProperties, meterRegistryProvider);

        return http
                .csrf(ServerHttpSecurity.CsrfSpec::disable)
                .cors(cors -> cors.configurationSource(corsConfigurationSource()))
                .securityContextRepository(NoOpServerSecurityContextRepository.getInstance())
                .headers(headers -> headers
                        .hsts(hsts -> hsts.maxAge(Duration.ofDays(365)).includeSubdomains(true))
                        .frameOptions(frameOptions -> frameOptions.mode(XFrameOptionsServerHttpHeadersWriter.Mode.DENY))
                        .contentTypeOptions(Customizer.withDefaults())
                        .xssProtection(Customizer.withDefaults())
                        .contentSecurityPolicy(csp -> csp
                                .policyDirectives("default-src 'self'; frame-ancestors 'none'; object-src 'none';")))
                .exceptionHandling(exceptions -> exceptions
                        .authenticationEntryPoint((exchange, ex) -> writeSecurityError(
                                exchange, HttpStatus.UNAUTHORIZED,
                                AuthResponseCode.AUTH_000401_UNAUTHORIZED.getCode(),
                                "Unauthorized access. Authentication is required."))
                        .accessDeniedHandler((exchange, ex) -> writeSecurityError(
                                exchange, HttpStatus.FORBIDDEN,
                                AuthResponseCode.AUTH_000403_ACCESS_DENIED.getCode(),
                                "Access denied. Insufficient permissions.")))
                .authorizeExchange((ServerHttpSecurity.AuthorizeExchangeSpec exchanges) -> {
                    ServerHttpSecurity.AuthorizeExchangeSpec.Access publicMatchers = exchanges
                            .pathMatchers(
                                    "/auths/register", "/auths/verify-email", "/auths/verify-email/**",
                                    "/auths/fp", "/auths/reset-password", "/auths/login", "/auths/refresh",
                                    "/auths/social/**", "/webhooks/**", "/api/users",
                                    "/.well-known/jwks.json",
                                    "/actuator/health", "/actuator/health/**", "/actuator/info");
                    ServerHttpSecurity.AuthorizeExchangeSpec spec = publicMatchers.permitAll();

                    if (applicationProperties.getSpringdoc().getSwaggerUi().isEnabled()) {
                        spec = spec.pathMatchers("/swagger-ui.html", "/swagger-ui/**", "/v3/api-docs/**", "/webjars/**")
                                .permitAll();
                    } else {
                        spec = spec.pathMatchers("/swagger-ui.html", "/swagger-ui/**", "/v3/api-docs/**", "/webjars/**")
                                .hasRole("ADMIN");
                    }

                    ServerWebExchangeMatcher managementPortPrometheusMatcher = exchange -> {
                        if (managementPort <= 0 || managementPort == serverPort) {
                            return ServerWebExchangeMatcher.MatchResult.notMatch();
                        }
                        InetSocketAddress localAddress = exchange.getRequest().getLocalAddress();
                        String path = exchange.getRequest().getPath().value();
                        if (localAddress != null
                                && localAddress.getPort() == managementPort
                                && "/actuator/prometheus".equals(path)) {
                            return ServerWebExchangeMatcher.MatchResult.match();
                        }
                        return ServerWebExchangeMatcher.MatchResult.notMatch();
                    };

                    spec = spec.matchers(managementPortPrometheusMatcher).permitAll();

                    spec.pathMatchers("/internal/**").hasAnyRole("ADMIN", "INTERNAL_JOB")
                            .pathMatchers("/api/users/bulk", "/api/jobs/**", "/actuator/**").hasRole("ADMIN")
                            .anyExchange().authenticated();
                })
                .addFilterAt(jwtAuthenticationWebFilter, SecurityWebFiltersOrder.AUTHENTICATION)
                .build();
    }
}
