package com.myerp.gateway.filters;

import java.util.List;

import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;

import reactor.core.publisher.Mono;

@Component
public class ContextFilter implements GlobalFilter {

    private static final List<String> PUBLIC_PATHS = List.of(
            "/login",
            "/user/register");

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {

        String path = exchange.getRequest().getPath().value();

        if(PUBLIC_PATHS.contains(path)) return chain.filter(exchange);

        return exchange.getPrincipal()
                .cast(JwtAuthenticationToken.class)
                .map(auth -> auth.getToken())
                .flatMap(jwt -> {
                    if (jwt == null) {
                        return chain.filter(exchange);
                    }

                    ServerHttpRequest mutatedRequest = exchange.getRequest().mutate()
                            .header("X-User-Email", jwt.getClaimAsString("sub"))
                            .header("X-User-Roles",
                                    String.join(",", jwt.getClaimAsStringList("roles")))
                            .build();

                    return chain.filter(
                            exchange.mutate().request(mutatedRequest).build());
                });
    }

}
