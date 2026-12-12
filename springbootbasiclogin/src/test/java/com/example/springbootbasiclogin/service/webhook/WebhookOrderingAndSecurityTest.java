package com.example.springbootbasiclogin.service.webhook;

import com.example.springbootbasiclogin.config.ApplicationPropertiesConfig;
import com.example.springbootbasiclogin.entity.Users;
import com.example.springbootbasiclogin.helper.RoleSyncHelper;
import com.example.springbootbasiclogin.helper.UserStubSyncHelper;
import com.example.springbootbasiclogin.repo.RoleRepository;
import com.example.springbootbasiclogin.repo.UserRepository;
import com.example.springbootbasiclogin.service.audit.SecurityAuditService;
import com.example.springbootbasiclogin.service.auth.TokenService;
import com.example.springbootbasiclogin.service.fusionauth.FusionAuthUserService;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.transaction.reactive.TransactionalOperator;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class WebhookOrderingAndSecurityTest {

    @Mock private UserRepository userRepository;
    @Mock private RoleRepository roleRepository;
    @Mock private RoleSyncHelper roleSyncHelper;
    @Mock private UserStubSyncHelper userStubSyncHelper;
    @Mock private FusionAuthUserService fusionAuthUserService;
    @Mock private TokenService tokenService;
    @Mock private TransactionalOperator transactionalOperator;
    @Mock private SecurityAuditService securityAuditService;

    private WebhookEventService webhookEventService;
    private ObjectMapper objectMapper;

    @BeforeEach
    void setUp() {
        objectMapper = new ObjectMapper();
        ApplicationPropertiesConfig props = new ApplicationPropertiesConfig();
        props.getAuth().getFusionauth().setClientId("app-1");

        lenient().when(fusionAuthUserService.evictProfileCache(any())).thenReturn(Mono.empty());
        lenient().when(transactionalOperator.transactional(any(Mono.class))).thenAnswer(inv -> inv.getArgument(0));
        lenient().when(securityAuditService.record(any(), any(), any(), any(), any())).thenReturn(Mono.empty());

        webhookEventService = new WebhookEventService(
                userRepository, roleRepository, roleSyncHelper, userStubSyncHelper,
                fusionAuthUserService, tokenService, props, transactionalOperator, securityAuditService);
    }

    @Test
    void staleOutOfOrderReactivateCannotResurrectNewerDeactivatedUser() throws Exception {
        Users deactivatedUser = new Users();
        deactivatedUser.setId(10);
        deactivatedUser.setFusionAuthUserId("fa-10");
        deactivatedUser.setUsername("carol");
        deactivatedUser.setActive(false);
        deactivatedUser.setLastCiamUpdateInstant(2000L); // newer deactivate already processed

        when(userStubSyncHelper.findLocalUser("fa-10", "carol@example.com", "carol"))
                .thenReturn(Mono.just(deactivatedUser));

        JsonNode staleEventUser = objectMapper.readTree(
                "{\"id\":\"fa-10\",\"username\":\"carol\",\"email\":\"carol@example.com\",\"lastUpdateInstant\":1500}");

        StepVerifier.create(webhookEventService.processEvent("user.reactivate", staleEventUser, "evt-old", 1500L))
                .verifyComplete();

        // Stale event MUST be ignored: user remains inactive and DB save is NOT called!
        assertThat(deactivatedUser.isActive()).isFalse();
        verify(userRepository, never()).save(any());
    }

    @Test
    void processEventWithoutLastUpdateInstantAndNullEventInstantDoesNotThrowNpe() throws Exception {
        Users user = new Users();
        user.setId(11);
        user.setFusionAuthUserId("fa-11");
        user.setUsername("dave");
        user.setActive(true);

        when(userStubSyncHelper.upsertStub("fa-11", "dave", "dave@example.com", true, true, true, null))
                .thenReturn(Mono.just(user));

        JsonNode userWithoutTimestamp = objectMapper.readTree(
                "{\"id\":\"fa-11\",\"username\":\"dave\",\"email\":\"dave@example.com\",\"active\":true}");

        StepVerifier.create(webhookEventService.processEvent("user.email.verified", userWithoutTimestamp, "evt-no-ts"))
                .verifyComplete();

        verify(fusionAuthUserService).evictProfileCache("fa-11");
    }
}
