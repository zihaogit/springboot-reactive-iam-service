package com.example.springbootbasiclogin.service.auth;

import com.example.springbootbasiclogin.config.ApplicationPropertiesConfig;
import org.springframework.http.HttpCookie;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ServerWebExchange;

import java.time.Duration;
import java.util.Locale;
import java.util.Optional;

@Service
public class AuthCookieService {

    public static final String ACCESS_TOKEN_COOKIE_NAME = "access_token";
    public static final String REFRESH_TOKEN_COOKIE_NAME = "refresh_token";
    public static final String OAUTH_BINDING_COOKIE_NAME = "oauth_state_binding";
    private static final String ROOT_PATH = "/";
    private static final String AUTHS_PATH = "/auths";

    private final ApplicationPropertiesConfig applicationProperties;

    public AuthCookieService(ApplicationPropertiesConfig applicationProperties) {
        this.applicationProperties = applicationProperties;
    }

    private boolean isSecureCookie() {
        String baseUrl = applicationProperties.getApp().getBaseUrl();
        return baseUrl != null && baseUrl.trim().toLowerCase(Locale.ROOT).startsWith("https://");
    }

    public ResponseCookie generateAccessTokenCookie(String token) {
        long accessTtl = applicationProperties.getAuth().getJwt().getAccessTokenTtl().getSeconds();
        return ResponseCookie.from(ACCESS_TOKEN_COOKIE_NAME, token != null ? token : "")
                .httpOnly(true)
                .secure(isSecureCookie())
                .sameSite("Lax")
                .path(ROOT_PATH)
                .maxAge(accessTtl)
                .build();
    }

    public ResponseCookie generateRefreshTokenCookie(String token) {
        long refreshTtl = applicationProperties.getAuth().getJwt().getRefreshTokenTtl().getSeconds();
        return ResponseCookie.from(REFRESH_TOKEN_COOKIE_NAME, token != null ? token : "")
                .httpOnly(true)
                .secure(isSecureCookie())
                .sameSite("Strict")
                .path(AUTHS_PATH)
                .maxAge(refreshTtl)
                .build();
    }

    public ResponseCookie generateOAuthBindingCookie(String bindingToken) {
        return ResponseCookie.from(OAUTH_BINDING_COOKIE_NAME, bindingToken != null ? bindingToken : "")
                .httpOnly(true)
                .secure(isSecureCookie())
                .sameSite("Lax")
                .path(AUTHS_PATH)
                .maxAge(Duration.ofMinutes(10))
                .build();
    }

    public ResponseCookie generateClearOAuthBindingCookie() {
        return ResponseCookie.from(OAUTH_BINDING_COOKIE_NAME, "")
                .httpOnly(true)
                .secure(isSecureCookie())
                .sameSite("Lax")
                .path(AUTHS_PATH)
                .maxAge(0)
                .build();
    }

    public ResponseCookie generateClearAccessTokenCookie() {
        return ResponseCookie.from(ACCESS_TOKEN_COOKIE_NAME, "")
                .httpOnly(true)
                .secure(isSecureCookie())
                .sameSite("Lax")
                .path(ROOT_PATH)
                .maxAge(0)
                .build();
    }

    public ResponseCookie generateClearRefreshTokenCookie() {
        return ResponseCookie.from(REFRESH_TOKEN_COOKIE_NAME, "")
                .httpOnly(true)
                .secure(isSecureCookie())
                .sameSite("Strict")
                .path(AUTHS_PATH)
                .maxAge(0)
                .build();
    }

    public void setAuthCookies(ServerWebExchange exchange, String accessToken, String refreshToken) {
        if (exchange == null) {
            return;
        }
        if (accessToken != null) {
            exchange.getResponse().addCookie(generateAccessTokenCookie(accessToken));
        }
        if (refreshToken != null) {
            exchange.getResponse().addCookie(generateRefreshTokenCookie(refreshToken));
        }
    }

    public void setOAuthBindingCookie(ServerWebExchange exchange, String bindingToken) {
        ResponseCookie cookie = generateOAuthBindingCookie(bindingToken);
        if (exchange != null && bindingToken != null && !bindingToken.isBlank()) {
            exchange.getResponse().addCookie(cookie);
        }
    }

    public void clearOAuthBindingCookie(ServerWebExchange exchange) {
        ResponseCookie cookie = generateClearOAuthBindingCookie();
        if (exchange != null) {
            exchange.getResponse().addCookie(cookie);
        }
    }

    public void clearAuthCookies(ServerWebExchange exchange) {
        if (exchange == null) {
            return;
        }
        exchange.getResponse().addCookie(generateClearAccessTokenCookie());
        exchange.getResponse().addCookie(generateClearRefreshTokenCookie());
    }

    public Optional<String> extractAccessToken(ServerWebExchange exchange) {
        return extractCookie(exchange, ACCESS_TOKEN_COOKIE_NAME);
    }

    public Optional<String> extractRefreshToken(ServerWebExchange exchange) {
        return extractCookie(exchange, REFRESH_TOKEN_COOKIE_NAME);
    }

    public Optional<String> extractOAuthBinding(ServerWebExchange exchange) {
        return extractCookie(exchange, OAUTH_BINDING_COOKIE_NAME);
    }

    private Optional<String> extractCookie(ServerWebExchange exchange, String name) {
        if (exchange == null) {
            return Optional.empty();
        }
        HttpCookie cookie = exchange.getRequest().getCookies().getFirst(name);
        return (cookie != null && !cookie.getValue().isBlank())
                ? Optional.of(cookie.getValue())
                : Optional.empty();
    }
}
