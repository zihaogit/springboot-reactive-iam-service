package com.example.springbootbasiclogin.config;

import com.example.springbootbasiclogin.exception.CustomException;
import com.example.springbootbasiclogin.service.auth.AuthCookieService;
import com.example.springbootbasiclogin.service.auth.TokenService;
import com.example.springbootbasiclogin.service.jwt.JwtService;
import com.example.springbootbasiclogin.util.SanitizeUtil;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpHeaders;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.ReactiveSecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;

import java.time.Instant;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

@Component
@Slf4j
public class JwtAuthenticationWebFilter implements WebFilter {

    public static final String BEARER_PREFIX = "Bearer ";
    public static final String ROLE_PREFIX = "ROLE_";

    private final JwtService jwtService;
    private final AuthCookieService authCookieService;
    private final TokenService tokenService;

    public JwtAuthenticationWebFilter(JwtService jwtService,
                                      AuthCookieService authCookieService,
                                      TokenService tokenService) {
        this.jwtService = jwtService;
        this.authCookieService = authCookieService;
        this.tokenService = tokenService;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        String authHeader = exchange.getRequest().getHeaders().getFirst(HttpHeaders.AUTHORIZATION);
        String token = null;

        if (authHeader != null && authHeader.startsWith(BEARER_PREFIX)) {
            token = authHeader.substring(BEARER_PREFIX.length()).trim();
        } else {
            token = authCookieService.extractAccessToken(exchange).orElse(null);
        }

        if (token != null) {
            try {
                Claims claims = jwtService.parseAndValidateToken(token);
                if (jwtService.isTokenType(claims, "ACCESS")) {
                    String subject = claims.getSubject();
                    String username = claims.get(JwtService.CLAIM_USERNAME, String.class);
                    Instant issuedAt = JwtService.extractIssuedAt(claims);
                    List<String> roles = extractRoles(claims);

                    List<SimpleGrantedAuthority> authorities = roles.stream()
                            .map(role -> {
                                String r = role.toUpperCase();
                                return r.startsWith(ROLE_PREFIX) ? r : ROLE_PREFIX + r;
                            })
                            .map(SimpleGrantedAuthority::new)
                            .toList();

                    return tokenService.isTokenRevoked(token, subject, issuedAt)
                            .onErrorReturn(false)
                            .flatMap(revoked -> {
                                if (Boolean.TRUE.equals(revoked)) {
                                    log.warn("Rejected revoked JWT access token for subject: {}", SanitizeUtil.forLog(subject));
                                    return chain.filter(exchange);
                                }

                                UsernamePasswordAuthenticationToken auth =
                                        new UsernamePasswordAuthenticationToken(subject, null, authorities);
                                Map<String, Object> details = new HashMap<>();
                                details.put(JwtService.CLAIM_USERNAME, username != null ? username : subject);
                                if (claims.get(JwtService.CLAIM_UID) != null) {
                                    details.put(JwtService.CLAIM_UID, claims.get(JwtService.CLAIM_UID));
                                }
                                if (claims.get(JwtService.CLAIM_FUSIONAUTH_ID) != null) {
                                    details.put(JwtService.CLAIM_FUSIONAUTH_ID, claims.get(JwtService.CLAIM_FUSIONAUTH_ID));
                                }
                                auth.setDetails(details);

                                log.debug("Authenticated JWT subject: {} (username={}) with authorities: {}",
                                        SanitizeUtil.forLog(subject), SanitizeUtil.forLog(username), authorities);

                                return chain.filter(exchange)
                                        .contextWrite(ReactiveSecurityContextHolder.withAuthentication(auth));
                            });
                }
            } catch (CustomException | JwtException | IllegalArgumentException e) {
                log.warn("JWT authentication failed: {}", e.getMessage());
            }
        }

        return chain.filter(exchange);
    }

    private List<String> extractRoles(Claims claims) {
        Object rolesObj = claims.get("roles");
        if (rolesObj instanceof List<?> list) {
            return list.stream()
                    .filter(String.class::isInstance)
                    .map(String.class::cast)
                    .toList();
        }
        return Collections.emptyList();
    }
}
