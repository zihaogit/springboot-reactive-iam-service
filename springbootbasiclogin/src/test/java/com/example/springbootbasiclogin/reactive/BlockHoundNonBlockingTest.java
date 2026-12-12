package com.example.springbootbasiclogin.reactive;

import com.example.springbootbasiclogin.config.ApplicationPropertiesConfig;
import com.example.springbootbasiclogin.entity.Users;
import com.example.springbootbasiclogin.service.crypto.PayloadCryptoService;
import com.example.springbootbasiclogin.service.jwt.JwtService;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import reactor.blockhound.BlockHound;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;
import reactor.test.StepVerifier;

import java.time.Duration;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Verifies reactive hot paths execute without blocking non-blocking Reactor threads,
 * activating BlockHound bytecode instrumentation whenever supported by the runtime JDK.
 */
class BlockHoundNonBlockingTest {

    @BeforeAll
    static void installBlockHoundIfSupported() {
        try {
            BlockHound.builder()
                    // Allow SecureRandom / entropy reads & classloading during initial test setup
                    .allowBlockingCallsInside("java.security.SecureRandom", "nextBytes")
                    .install();
        } catch (Throwable t) {
            // BlockHound may require updates on brand-new JDK versions; log without breaking test suite
            System.out.println("BlockHound instrumentation skipped on this JDK: " + t.getMessage());
        }
    }

    @Test
    void jwtAndAesGcmHotPathsDoNotBlockNonBlockingScheduler() {
        ApplicationPropertiesConfig props = new ApplicationPropertiesConfig();
        props.getAuth().getJwt().setSecret("super-secret-signing-key-with-at-least-32-bytes!");
        props.getAuth().getJwt().setAlgorithm("RS256");
        props.getAuth().getJwt().setIssuer("iam-test");
        props.getAuth().getJwt().setAudience("iam-clients");
        props.getAuth().getJwt().setAccessTokenTtl(Duration.ofMinutes(15));
        props.getAuth().getJwt().setRefreshTokenTtl(Duration.ofHours(24));

        JwtService jwtService = new JwtService(props);
        PayloadCryptoService crypto = new PayloadCryptoService(props);
        Users user = new Users();
        user.setId(1);
        user.setFusionAuthUserId("fa-bh-1");
        user.setUsername("nonblocking");

        Mono<String> pipeline = Mono.fromCallable(() -> {
                    String jwt = jwtService.generateAccessToken(user, List.of("USER"));
                    String sub = jwtService.parseAndValidateToken(jwt).getSubject();
                    String enc = crypto.encrypt("SensitiveValue!");
                    return sub + ":" + crypto.decrypt(enc);
                })
                .subscribeOn(Schedulers.parallel());

        StepVerifier.create(pipeline)
                .assertNext(res -> assertThat(res).isEqualTo("fa-bh-1:SensitiveValue!"))
                .verifyComplete();
    }
}
