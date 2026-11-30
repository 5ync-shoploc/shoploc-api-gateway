package com.shoploc.shoplocapigateway.security;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.reactive.AutoConfigureWebTestClient;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.reactive.server.WebTestClient;

/**
 * La Gateway ne doit bloquer aucune route elle-même (permitAll, voir SecurityConfig) :
 * sans ce réglage, Spring Security WebFlux sécuriserait par défaut tout le trafic et
 * renverrait 401/403 avant même d'atteindre JwtIdentityFilter ou le routage.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@AutoConfigureWebTestClient
class SecurityConfigTest {

    @Autowired
    private WebTestClient webTestClient;

    @Test
    void anonymousRequestIsNotBlockedByGatewaySecurity() {
        webTestClient.get().uri("/actuator/health")
                .exchange()
                .expectStatus().is2xxSuccessful();
    }
}
