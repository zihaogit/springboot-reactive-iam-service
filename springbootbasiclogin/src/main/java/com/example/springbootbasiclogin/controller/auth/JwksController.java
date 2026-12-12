package com.example.springbootbasiclogin.controller.auth;

import com.example.springbootbasiclogin.service.jwt.JwtService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;

import java.time.Duration;
import java.util.Map;

/**
 * Publishes RFC 7517 JSON Web Key Set (JWKS) so downstream microservices and API gateways
 * can verify RS256 access tokens locally without sharing any symmetric signing secret.
 */
@RestController
@RequiredArgsConstructor
public class JwksController {

    private final JwtService jwtService;

    @GetMapping("/.well-known/jwks.json")
    public Mono<ResponseEntity<Map<String, Object>>> jwks() {
        return Mono.just(ResponseEntity.ok()
                .cacheControl(CacheControl.maxAge(Duration.ofMinutes(5)).cachePublic())
                .body(jwtService.getJwks()));
    }
}
