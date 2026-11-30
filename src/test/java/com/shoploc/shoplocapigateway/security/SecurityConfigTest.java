package com.shoploc.shoplocapigateway.security;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.web.reactive.server.WebTestClient;

/**
 * La Gateway ne doit bloquer aucune route elle-même (permitAll, voir SecurityConfig) :
 * sans ce réglage, Spring Security WebFlux sécuriserait par défaut tout le trafic et
 * renverrait 401/403 avant même d'atteindre JwtIdentityFilter ou le routage.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class SecurityConfigTest {

    @LocalServerPort
    private int port;

    @Test
    void anonymousRequestIsNotBlockedByGatewaySecurity() {
        WebTestClient.bindToServer()
                .baseUrl("http://localhost:" + port)
                .build()
                .get().uri("/actuator/health")
                .exchange()
                .expectStatus().is2xxSuccessful();
    }
}
