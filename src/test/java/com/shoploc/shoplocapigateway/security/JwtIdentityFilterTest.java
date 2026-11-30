package com.shoploc.shoplocapigateway.security;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.core.Ordered;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Couvre la traduction JWT -> X-User-Id/X-User-Role (SCRUM-63) : absence de token,
 * token valide avec/sans rôle ShopLoc reconnu, token invalide, et l'effacement des
 * en-têtes forgés par l'appelant (anti-spoofing).
 */
@ExtendWith(MockitoExtension.class)
class JwtIdentityFilterTest {

    private static final String USER_ID_HEADER = "X-User-Id";
    private static final String USER_ROLE_HEADER = "X-User-Role";

    @Mock
    private ReactiveJwtDecoder jwtDecoder;

    @Mock
    private GatewayFilterChain chain;

    private JwtIdentityFilter filter;

    @BeforeEach
    void setUp() {
        filter = new JwtIdentityFilter(jwtDecoder);
        // lenient : runsBeforeRouting n'appelle pas la chaîne, Mockito le signalerait sinon.
        lenient().when(chain.filter(any())).thenReturn(Mono.empty());
    }

    @Test
    void runsBeforeRouting() {
        assertThat(filter.getOrder()).isEqualTo(Ordered.HIGHEST_PRECEDENCE);
    }

    @Test
    void noAuthorizationHeader_doesNotSetUserHeaders() {
        ServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/products").build());

        StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();

        ServerHttpRequest routed = capturedRequest();
        assertThat(routed.getHeaders().get(USER_ID_HEADER)).isNull();
        assertThat(routed.getHeaders().get(USER_ROLE_HEADER)).isNull();
    }

    @Test
    void callerSuppliedHeadersAreStripped_whenNoToken() {
        ServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/products")
                        .header(USER_ID_HEADER, "attacker")
                        .header(USER_ROLE_HEADER, "ADMIN")
                        .build());

        StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();

        ServerHttpRequest routed = capturedRequest();
        assertThat(routed.getHeaders().get(USER_ID_HEADER)).isNull();
        assertThat(routed.getHeaders().get(USER_ROLE_HEADER)).isNull();
    }

    @Test
    void validTokenWithRecognizedRole_setsUserHeaders() {
        when(jwtDecoder.decode("good-token")).thenReturn(Mono.just(jwtWithRole("user-123", "COMMERCANT")));

        ServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/products")
                        .header("Authorization", "Bearer good-token")
                        .build());

        StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();

        ServerHttpRequest routed = capturedRequest();
        assertThat(routed.getHeaders().getFirst(USER_ID_HEADER)).isEqualTo("user-123");
        assertThat(routed.getHeaders().getFirst(USER_ROLE_HEADER)).isEqualTo("COMMERCANT");
    }

    @Test
    void validTokenReplacesHeadersSuppliedByCaller() {
        when(jwtDecoder.decode("good-token")).thenReturn(Mono.just(jwtWithRole("user-123", "CLIENT")));

        ServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/products")
                        .header("Authorization", "Bearer good-token")
                        .header(USER_ID_HEADER, "attacker")
                        .header(USER_ROLE_HEADER, "ADMIN")
                        .build());

        StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();

        ServerHttpRequest routed = capturedRequest();
        assertThat(routed.getHeaders().getFirst(USER_ID_HEADER)).isEqualTo("user-123");
        assertThat(routed.getHeaders().getFirst(USER_ROLE_HEADER)).isEqualTo("CLIENT");
    }

    @Test
    void bearerPrefixIsCaseInsensitive() {
        when(jwtDecoder.decode("good-token")).thenReturn(Mono.just(jwtWithRole("user-123", "CLIENT")));

        ServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/products")
                        .header("Authorization", "bearer good-token")
                        .build());

        StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();

        assertThat(capturedRequest().getHeaders().getFirst(USER_ID_HEADER)).isEqualTo("user-123");
    }

    @Test
    void tokenWithoutRecognizedRole_doesNotSetUserHeaders() {
        Jwt jwt = jwtWithRealmAccess("user-123", Map.of("roles", List.of("SUPERADMIN")));
        when(jwtDecoder.decode("good-token")).thenReturn(Mono.just(jwt));

        ServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/products")
                        .header("Authorization", "Bearer good-token")
                        .build());

        StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();

        ServerHttpRequest routed = capturedRequest();
        assertThat(routed.getHeaders().get(USER_ID_HEADER)).isNull();
        assertThat(routed.getHeaders().get(USER_ROLE_HEADER)).isNull();
    }

    @Test
    void tokenWithoutRealmAccessClaim_doesNotSetUserHeaders() {
        Jwt jwt = new Jwt("good-token", Instant.now(), Instant.now().plusSeconds(60),
                Map.of("alg", "none"), Map.of("sub", "user-123"));
        when(jwtDecoder.decode("good-token")).thenReturn(Mono.just(jwt));

        ServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/products")
                        .header("Authorization", "Bearer good-token")
                        .build());

        StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();

        assertThat(capturedRequest().getHeaders().get(USER_ID_HEADER)).isNull();
    }

    @Test
    void invalidToken_decoderErrors_doesNotSetUserHeaders() {
        when(jwtDecoder.decode("bad-token"))
                .thenReturn(Mono.error(new RuntimeException("invalid signature")));

        ServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/products")
                        .header("Authorization", "Bearer bad-token")
                        .build());

        StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();

        ServerHttpRequest routed = capturedRequest();
        assertThat(routed.getHeaders().get(USER_ID_HEADER)).isNull();
        assertThat(routed.getHeaders().get(USER_ROLE_HEADER)).isNull();
    }

    private ServerHttpRequest capturedRequest() {
        ArgumentCaptor<ServerWebExchange> captor = ArgumentCaptor.forClass(ServerWebExchange.class);
        verify(chain).filter(captor.capture());
        return captor.getValue().getRequest();
    }

    private static Jwt jwtWithRole(String subject, String role) {
        return jwtWithRealmAccess(subject, Map.of("roles", List.of(role)));
    }

    private static Jwt jwtWithRealmAccess(String subject, Map<String, Object> realmAccess) {
        return new Jwt("good-token", Instant.now(), Instant.now().plusSeconds(60),
                Map.of("alg", "none"),
                Map.of("sub", subject, "realm_access", realmAccess));
    }
}
