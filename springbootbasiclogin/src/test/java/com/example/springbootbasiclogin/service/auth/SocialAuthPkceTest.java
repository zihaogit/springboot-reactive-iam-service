package com.example.springbootbasiclogin.service.auth;

import com.example.springbootbasiclogin.config.ApplicationPropertiesConfig;
import com.example.springbootbasiclogin.constant.AuthResponseCode;
import com.example.springbootbasiclogin.exception.CustomException;
import com.example.springbootbasiclogin.helper.RoleSyncHelper;
import com.example.springbootbasiclogin.helper.UserStubSyncHelper;
import com.example.springbootbasiclogin.repo.UserRepository;
import com.example.springbootbasiclogin.service.audit.SecurityAuditService;
import com.example.springbootbasiclogin.service.fusionauth.FusionAuthUserService;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.data.redis.core.ReactiveRedisTemplate;
import org.springframework.data.redis.core.ReactiveValueOperations;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class SocialAuthPkceTest {

    @Mock private UserRepository userRepository;
    @Mock private AuthService authService;
    @Mock private RoleSyncHelper roleSyncHelper;
    @Mock private UserStubSyncHelper userStubSyncHelper;
    @Mock private FusionAuthUserService fusionAuthUserService;
    @Mock private ReactiveRedisTemplate<String, String> redisTemplate;
    @Mock private ReactiveValueOperations<String, String> valueOps;
    @Mock private SecurityAuditService securityAuditService;

    private SocialAuthService socialAuthService;

    @BeforeEach
    void setUp() {
        ApplicationPropertiesConfig props = new ApplicationPropertiesConfig();
        props.getAuth().getFusionauth().setBaseUrl("http://localhost:9011");
        props.getAuth().getFusionauth().setClientId("client-1");
        props.getAuth().getFusionauth().setClientSecret("secret-1");
        props.getAuth().getFusionauth().setRedirectUri("http://localhost:8080/auths/social/callback");

        lenient().when(redisTemplate.opsForValue()).thenReturn(valueOps);
        lenient().when(valueOps.set(anyString(), anyString(), any(Duration.class))).thenReturn(Mono.just(true));

        socialAuthService = new SocialAuthService(
                WebClient.builder().baseUrl("http://localhost:9011").build(),
                props, userRepository, authService, roleSyncHelper, userStubSyncHelper,
                fusionAuthUserService, redisTemplate, new ObjectMapper(), securityAuditService);
    }

    @Test
    void authorizeUrlIncludesPkceS256ChallengeAndNonce() {
        StepVerifier.create(socialAuthService.initiateOAuthSession(true))
                .assertNext(init -> {
                    assertThat(init.state()).isNotBlank();
                    assertThat(init.codeChallenge()).isNotBlank();
                    assertThat(init.nonce()).isNotBlank();
                    assertThat(init.bindingToken()).isNotBlank();

                    String url = socialAuthService.getAuthorizeUrl("google", init);
                    assertThat(url).contains("code_challenge=" + init.codeChallenge());
                    assertThat(url).contains("code_challenge_method=S256");
                    assertThat(url).contains("nonce=" + init.nonce());
                    assertThat(url).contains("state=" + init.state());
                })
                .verifyComplete();
    }

    @Test
    void rejectsCallbackWhenBrowserStateBindingCookieDoesNotMatch() {
        String storedStateJson = "{\"codeVerifier\":\"v1\",\"nonce\":\"n1\",\"bindingHash\":\""
                + OtpRedisServiceImpl.sha256("real-browser-cookie") + "\"}";
        when(valueOps.getAndDelete("oauth:state:state-123")).thenReturn(Mono.just(storedStateJson));

        StepVerifier.create(socialAuthService.handleCallback("auth-code", "state-123", "wrong-cookie"))
                .expectErrorMatches(err -> err instanceof CustomException ce
                        && ce.getAuthResponseCode() == AuthResponseCode.AUTH_000403_ACCESS_DENIED)
                .verify();
    }
}
