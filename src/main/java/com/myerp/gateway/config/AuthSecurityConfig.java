package com.myerp.gateway.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.web.server.SecurityWebFilterChain;
import org.springframework.security.web.server.authentication.ServerAuthenticationConverter;

@Configuration
@EnableWebFluxSecurity
public class AuthSecurityConfig {
    
    @Bean
    SecurityWebFilterChain springSecurityFilterChain(ServerHttpSecurity http, ServerAuthenticationConverter converter) {

        http
            .csrf(ServerHttpSecurity.CsrfSpec::disable)

            .authorizeExchange(exchange -> exchange
                .pathMatchers(
                    "/auth/login",
                    "/auth/user/register"
                ).permitAll()
                .anyExchange().authenticated()
            )

            .oauth2ResourceServer(oauth2 ->
                oauth2.bearerTokenConverter(converter).jwt(Customizer.withDefaults())
            );

        return http.build();
    }

}
