package com.example.springbootbasiclogin.config;

import com.example.springbootbasiclogin.exception.CustomException;
import com.example.springbootbasiclogin.service.auth.AuthCookieService;
import com.example.springbootbasiclogin.service.auth.TokenService;
import com.example.springbootbasiclogin.service.jwt.JwtService;
import com.example.springbootbasiclogin.util.SanitizeUtil;
import com.nimbusds.jwt.JWTClaimsSet;
import io.micrometer.core.instrument.MeterRegistry;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.ReactiveSecurityContextHolder;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Authenticates incoming requests via Bearer JWT, HttpOnly cookie JWT (with Origin/Sec-Fetch-Site CSRF guard),
 * or dedicated X-Internal-Job-Token for Kubernetes CronJobs calling /internal/**.
 *
 * <p>Intentionally NOT annotated as {@code @Component} so Spring WebFlux does not auto-register it twice
 * alongside {@link SecurityConfig#securityWebFilterChain}.</p>
 */
@Slf4j
public class JwtAuthenticationWebFilter implements WebFilter {

    public static final String BEARER_PREFIX = "Bearer ";
    public static final String ROLE_PREFIX = "ROLE_";
    public static final String INTERNAL_JOB_TOKEN_HEADER = "X-Internal-Job-Token";

    private static final Set<HttpMethod> STATE_CHANGING_METHODS = Set.of(
            HttpMethod.POST, HttpMethod.PUT, HttpMethod.PATCH, HttpMethod.DELETE
    );

    private final JwtService jwtService;
    private final AuthCookieService authCookieService;
    private final TokenService tokenService;
    private final ApplicationPropertiesConfig applicationProperties;
    private final ObjectProvider<MeterRegistry> meterRegistryProvider;

    public JwtAuthenticationWebFilter(JwtService jwtService,
                                      AuthCookieService authCookieService,
                                      TokenService tokenService,
                                      ApplicationPropertiesConfig applicationProperties,
                                      ObjectProvider<MeterRegistry> meterRegistryProvider) {
        this.jwtService = jwtService;
        this.authCookieService = authCookieService;
        this.tokenService = tokenService;
        this.applicationProperties = applicationProperties;
        this.meterRegistryProvider = meterRegistryProvider;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        String path = exchange.getRequest().getPath().value();

        // 1. Dedicated service-to-service token auth for Kubernetes CronJobs (/internal/**)
        if (path.startsWith("/internal/")) {
            String providedJobToken = exchange.getRequest().getHeaders().getFirst(INTERNAL_JOB_TOKEN_HEADER);
            String configuredJobToken = applicationProperties.getAuth().getInternalJob().getToken();
            if (providedJobToken != null && !providedJobToken.isBlank()
                    && configuredJobToken != null && !configuredJobToken.isBlank()
                    && MessageDigest.isEqual(
                            configuredJobToken.getBytes(StandardCharsets.UTF_8),
                            providedJobToken.getBytes(StandardCharsets.UTF_8))) {
                UsernamePasswordAuthenticationToken internalAuth = new UsernamePasswordAuthenticationToken(
                        "k8s-cronjob-system",
                        null,
                        List.of(new SimpleGrantedAuthority("ROLE_INTERNAL_JOB"), new SimpleGrantedAuthority("ROLE_ADMIN"))
                );
                return chain.filter(exchange)
                        .contextWrite(ReactiveSecurityContextHolder.withAuthentication(internalAuth));
            }
        }

        // 2. Bearer header or HttpOnly access_token cookie authentication
        String authHeader = exchange.getRequest().getHeaders().getFirst(HttpHeaders.AUTHORIZATION);
        String token = null;
        boolean authenticatedViaCookie = false;

        if (authHeader != null && authHeader.startsWith(BEARER_PREFIX)) {
            token = authHeader.substring(BEARER_PREFIX.length()).trim();
        } else {
            token = authCookieService.extractAccessToken(exchange).orElse(null);
            authenticatedViaCookie = (token != null);
        }

        if (token != null) {
            // CSRF origin guard when authenticating state-changing requests via browser cookies
            if (authenticatedViaCookie && isStateChangingRequest(exchange) && !isTrustedOrigin(exchange)) {
                log.warn("Rejected cookie-authenticated state-changing request from untrusted origin to {}", SanitizeUtil.forLog(path));
                return chain.filter(exchange);
            }

            try {
                JWTClaimsSet claims = jwtService.parseAndValidateToken(token);
                if (jwtService.isTokenType(claims, "ACCESS")) {
                    String subject = claims.getSubject();
                    String username = JwtService.getStringClaim(claims, JwtService.CLAIM_USERNAME);
                    Instant issuedAt = JwtService.extractIssuedAt(claims);
                    String jti = claims.getJWTID();
                    List<String> roles = extractRoles(claims);

                    List<SimpleGrantedAuthority> authorities = roles.stream()
                            .map(role -> {
                                String r = role.toUpperCase();
                                return r.startsWith(ROLE_PREFIX) ? r : ROLE_PREFIX + r;
                            })
                            .map(SimpleGrantedAuthority::new)
                            .toList();

                    boolean failClosed = applicationProperties.getAuth().getJwt().isRevocationFailClosed();

                    return tokenService.isTokenRevoked(token, subject, issuedAt, jti)
                            .onErrorResume(redisErr -> {
                                MeterRegistry registry = meterRegistryProvider.getIfAvailable();
                                if (registry != null) {
                                    registry.counter("auth_revocation_check_errors_total",
                                            "mode", failClosed ? "fail_closed" : "fail_open").increment();
                                }
                                log.error("Redis revocation check failed for subject={} (failClosed={}): {}",
                                        SanitizeUtil.forLog(subject), failClosed, redisErr.getMessage());
                                return Mono.just(failClosed);
                            })
                            .flatMap(revoked -> {
                                if (Boolean.TRUE.equals(revoked)) {
                                    log.warn("Rejected revoked or unverifiable JWT access token for subject: {}",
                                            SanitizeUtil.forLog(subject));
                                    return chain.filter(exchange);
                                }

                                UsernamePasswordAuthenticationToken auth =
                                        new UsernamePasswordAuthenticationToken(subject, null, authorities);
                                Map<String, Object> details = new HashMap<>();
                                details.put(JwtService.CLAIM_USERNAME, username != null ? username : subject);
                                if (claims.getClaim(JwtService.CLAIM_UID) != null) {
                                    details.put(JwtService.CLAIM_UID, claims.getClaim(JwtService.CLAIM_UID));
                                }
                                if (claims.getClaim(JwtService.CLAIM_FUSIONAUTH_ID) != null) {
                                    details.put(JwtService.CLAIM_FUSIONAUTH_ID, claims.getClaim(JwtService.CLAIM_FUSIONAUTH_ID));
                                }
                                auth.setDetails(details);

                                log.debug("Authenticated JWT subject: {} (username={}) with authorities: {}",
                                        SanitizeUtil.forLog(subject), SanitizeUtil.forLog(username), authorities);

                                return chain.filter(exchange)
                                        .contextWrite(ReactiveSecurityContextHolder.withAuthentication(auth));
                            });
                }
            } catch (CustomException | IllegalArgumentException e) {
                log.warn("JWT authentication failed: {}", e.getMessage());
            }
        }

        return chain.filter(exchange);
    }

    private boolean isStateChangingRequest(ServerWebExchange exchange) {
        HttpMethod method = exchange.getRequest().getMethod();
        return method != null && STATE_CHANGING_METHODS.contains(method);
    }

    private boolean isTrustedOrigin(ServerWebExchange exchange) {
        String secFetchSite = exchange.getRequest().getHeaders().getFirst("Sec-Fetch-Site");
        if (secFetchSite != null && ("cross-site".equalsIgnoreCase(secFetchSite))) {
            return false;
        }
        String origin = exchange.getRequest().getHeaders().getFirst(HttpHeaders.ORIGIN);
        if (origin == null || origin.isBlank()) {
            // Non-browser clients (Postman/curl) or same-origin requests without Origin header
            return true;
        }
        List<String> allowedOrigins = applicationProperties.getApp().getAllowedOrigins();
        if (allowedOrigins != null && allowedOrigins.stream().anyMatch(origin::equalsIgnoreCase)) {
            return true;
        }
        String baseUrl = applicationProperties.getApp().getBaseUrl();
        if (baseUrl != null && !baseUrl.isBlank()) {
            try {
                URI baseUri = URI.create(baseUrl);
                String baseOrigin = baseUri.getScheme() + "://" + baseUri.getAuthority();
                return origin.equalsIgnoreCase(baseOrigin);
            } catch (IllegalArgumentException ignored) {
                return false;
            }
        }
        return false;
    }

    private List<String> extractRoles(JWTClaimsSet claims) {
        Object rolesObj = claims.getClaim("roles");
        if (rolesObj instanceof List<?> list) {
            return list.stream()
                    .filter(String.class::isInstance)
                    .map(String.class::cast)
                    .toList();
        }
        return Collections.emptyList();
    }
}
