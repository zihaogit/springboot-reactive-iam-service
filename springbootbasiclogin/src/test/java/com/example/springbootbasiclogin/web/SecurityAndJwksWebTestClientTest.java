package com.example.springbootbasiclogin.web;

import com.example.springbootbasiclogin.config.ApplicationPropertiesConfig;
import com.example.springbootbasiclogin.config.JacksonConfig;
import com.example.springbootbasiclogin.config.JwtAuthenticationWebFilter;
import com.example.springbootbasiclogin.config.SecurityConfig;
import com.example.springbootbasiclogin.controller.auth.JwksController;
import com.example.springbootbasiclogin.controller.internal.InternalJobController;
import com.example.springbootbasiclogin.entity.Users;
import com.example.springbootbasiclogin.repo.OutboxEventRepository;
import com.example.springbootbasiclogin.repo.ProcessedWebhookEventRepository;
import com.example.springbootbasiclogin.repo.RoleRepository;
import com.example.springbootbasiclogin.repo.UserRepository;
import com.example.springbootbasiclogin.service.auth.AuthCookieService;
import com.example.springbootbasiclogin.service.auth.TokenService;
import com.example.springbootbasiclogin.service.bulk.BulkJobService;
import com.example.springbootbasiclogin.service.fusionauth.CiamReconciliationService;
import com.example.springbootbasiclogin.service.fusionauth.FusionAuthUserService;
import com.example.springbootbasiclogin.service.jwt.JwtService;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.web.server.SecurityWebFilterChain;
import org.springframework.security.web.server.WebFilterChainProxy;
import org.springframework.test.web.reactive.server.WebTestClient;
import reactor.core.publisher.Mono;

import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * WebTestClient security contract tests validating:
 * <ul>
 *   <li>Public RS256 JWKS endpoint (/.well-known/jwks.json)</li>
 *   <li>X-Internal-Job-Token authentication for Kubernetes CronJobs (/internal/jobs/*)</li>
 *   <li>Fail-closed JWT revocation when Redis throws errors</li>
 *   <li>CSRF Origin / Sec-Fetch-Site guard on cookie-authenticated POST requests</li>
 * </ul>
 */
class SecurityAndJwksWebTestClientTest {

    private static final String INTERNAL_TOKEN = "super-secure-internal-cronjob-token-32-chars!!";

    private JwtService jwtService;
    private TokenService tokenService;
    private WebTestClient webTestClient;
    private WebFilterChainProxy securityFilterProxy;
    private SimpleMeterRegistry meterRegistry;

    @BeforeEach
    void setUp() {
        ApplicationPropertiesConfig props = new ApplicationPropertiesConfig();
        props.getApp().setBaseUrl("http://localhost:8080");
        props.getApp().setAllowedOrigins(List.of("http://localhost:3000", "http://localhost:8080"));
        props.getSpringdoc().getSwaggerUi().setEnabled(false);
        props.getAuth().getJwt().setSecret("super-secret-signing-key-with-at-least-32-bytes!");
        props.getAuth().getJwt().setAlgorithm("RS256");
        props.getAuth().getJwt().setKeyId("test-kid-1");
        props.getAuth().getJwt().setIssuer("iam-test");
        props.getAuth().getJwt().setAudience("iam-clients");
        props.getAuth().getJwt().setAccessTokenTtl(Duration.ofMinutes(15));
        props.getAuth().getJwt().setRefreshTokenTtl(Duration.ofHours(24));
        props.getAuth().getJwt().setRevocationFailClosed(true);
        props.getAuth().getInternalJob().setToken(INTERNAL_TOKEN);

        jwtService = new JwtService(props);
        AuthCookieService cookieService = new AuthCookieService(props);
        tokenService = mock(TokenService.class);
        meterRegistry = new SimpleMeterRegistry();

        SecurityConfig securityConfig = new SecurityConfig(
                jwtService, cookieService, tokenService, props,
                new JacksonConfig().objectMapper(), singleProvider(null), singleProvider(meterRegistry));

        SecurityWebFilterChain filterChain = securityConfig.securityWebFilterChain(ServerHttpSecurity.http());
        securityFilterProxy = new WebFilterChainProxy(filterChain);

        JwksController jwksController = new JwksController(jwtService);
        InternalJobController internalJobController = new InternalJobController(
                mock(ProcessedWebhookEventRepository.class),
                mock(OutboxEventRepository.class),
                mock(UserRepository.class),
                mock(RoleRepository.class),
                mock(BulkJobService.class),
                mock(FusionAuthUserService.class),
                mock(CiamReconciliationService.class)
        );

        webTestClient = WebTestClient
                .bindToController(jwksController, internalJobController)
                .webFilter(securityFilterProxy)
                .configureClient()
                .baseUrl("http://localhost:8080")
                .build();
    }

    @Test
    void jwksEndpointIsPublicAndExposesRsaPublicKey() {
        webTestClient.get()
                .uri("/.well-known/jwks.json")
                .exchange()
                .expectStatus().isOk()
                .expectBody()
                .jsonPath("$.keys[0].kty").isEqualTo("RSA")
                .jsonPath("$.keys[0].alg").isEqualTo("RS256")
                .jsonPath("$.keys[0].kid").isEqualTo("test-kid-1");
    }

    @Test
    void internalCronJobEndpointEnforcesInternalJobToken() {
        // 1. Anonymous request -> 401
        webTestClient.post()
                .uri("/internal/jobs/cleanup-otps")
                .exchange()
                .expectStatus().isUnauthorized();

        // 2. Wrong internal token -> 401
        webTestClient.post()
                .uri("/internal/jobs/cleanup-otps")
                .header(JwtAuthenticationWebFilter.INTERNAL_JOB_TOKEN_HEADER, "wrong-token")
                .exchange()
                .expectStatus().isUnauthorized();

        // 3. Valid X-Internal-Job-Token -> 200 OK
        webTestClient.post()
                .uri("/internal/jobs/cleanup-otps")
                .header(JwtAuthenticationWebFilter.INTERNAL_JOB_TOKEN_HEADER, INTERNAL_TOKEN)
                .exchange()
                .expectStatus().isOk()
                .expectBody()
                .jsonPath("$.status").isEqualTo("SUCCESS");
    }

    @Test
    void jwtFilterFailsClosedWhenRedisRevocationCheckErrors() {
        Users admin = new Users();
        admin.setId(1);
        admin.setFusionAuthUserId("fa-admin-1");
        admin.setUsername("admin");
        String adminJwt = jwtService.generateAccessToken(admin, List.of("ADMIN"));

        // Simulate Redis outage during revocation check
        when(tokenService.isTokenRevoked(anyString(), anyString(), any(), any()))
                .thenReturn(Mono.error(new RuntimeException("Redis connection refused")));

        webTestClient.post()
                .uri("/internal/jobs/cleanup-otps")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminJwt)
                .exchange()
                .expectStatus().isUnauthorized();
    }

    @Test
    void rejectsCookieAuthenticatedPostFromUntrustedCrossSiteOrigin() {
        Users admin = new Users();
        admin.setId(1);
        admin.setFusionAuthUserId("fa-admin-1");
        admin.setUsername("admin");
        String adminJwt = jwtService.generateAccessToken(admin, List.of("ADMIN"));

        when(tokenService.isTokenRevoked(anyString(), anyString(), any(), any()))
                .thenReturn(Mono.just(false));

        // Cross-site Origin header -> rejected (403) by CORS policy
        webTestClient.post()
                .uri("/internal/jobs/cleanup-otps")
                .cookie(AuthCookieService.ACCESS_TOKEN_COOKIE_NAME, adminJwt)
                .header(HttpHeaders.ORIGIN, "https://evil-attacker.example")
                .header("Sec-Fetch-Site", "cross-site")
                .exchange()
                .expectStatus().isForbidden();

        // Cross-site Sec-Fetch-Site without Origin -> rejected (401) by JwtAuthenticationWebFilter CSRF guard
        webTestClient.post()
                .uri("/internal/jobs/cleanup-otps")
                .cookie(AuthCookieService.ACCESS_TOKEN_COOKIE_NAME, adminJwt)
                .header("Sec-Fetch-Site", "cross-site")
                .exchange()
                .expectStatus().isUnauthorized();

        // Trusted same-origin cookie request -> 200 OK
        webTestClient.post()
                .uri("/internal/jobs/cleanup-otps")
                .cookie(AuthCookieService.ACCESS_TOKEN_COOKIE_NAME, adminJwt)
                .header(HttpHeaders.ORIGIN, "http://localhost:8080")
                .header("Sec-Fetch-Site", "same-origin")
                .exchange()
                .expectStatus().isOk();
    }

    @Test
    void prometheusActuatorEndpointPermittedOnlyOnManagementPort8081() {
        MockServerWebExchange mgmtPrometheus = MockServerWebExchange.from(
                MockServerHttpRequest.get("/actuator/prometheus")
                        .localAddress(new InetSocketAddress("127.0.0.1", 8081)));
        securityFilterProxy.filter(mgmtPrometheus, ex -> {
            ex.getResponse().setStatusCode(HttpStatus.OK);
            return ex.getResponse().setComplete();
        }).block();
        assertThat(mgmtPrometheus.getResponse().getStatusCode()).isEqualTo(HttpStatus.OK);

        MockServerWebExchange mainPortPrometheus = MockServerWebExchange.from(
                MockServerHttpRequest.get("/actuator/prometheus")
                        .localAddress(new InetSocketAddress("127.0.0.1", 8080)));
        securityFilterProxy.filter(mainPortPrometheus, ex -> {
            ex.getResponse().setStatusCode(HttpStatus.OK);
            return ex.getResponse().setComplete();
        }).block();
        assertThat(mainPortPrometheus.getResponse().getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);

        MockServerWebExchange mgmtOtherActuator = MockServerWebExchange.from(
                MockServerHttpRequest.get("/actuator/metrics")
                        .localAddress(new InetSocketAddress("127.0.0.1", 8081)));
        securityFilterProxy.filter(mgmtOtherActuator, ex -> {
            ex.getResponse().setStatusCode(HttpStatus.OK);
            return ex.getResponse().setComplete();
        }).block();
        assertThat(mgmtOtherActuator.getResponse().getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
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
