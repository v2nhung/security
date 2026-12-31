package com.v2nhung.security;

import com.v2nhung.security.converter.ResolveConverter;
import com.v2nhung.security.filter.OidcAuthenticationFilter;
import com.v2nhung.security.provider.KeycloakJwtConverter;
import com.v2nhung.security.provider.SimpleProvider;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationProvider;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.AnonymousAuthenticationFilter;
import org.springframework.security.web.authentication.HttpStatusEntryPoint;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

import java.util.Collections;
import java.util.List;

@Configuration
@EnableWebSecurity
@RequiredArgsConstructor
public class SecurityConfig {

    private final ResolveConverter resolveConverter;
    private final JwtDecoder jwtDecoder;

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http, AuthenticationManager authenticationManager) throws Exception {
        OidcAuthenticationFilter oidcFilter = new OidcAuthenticationFilter(resolveConverter, authenticationManager);

        http
                // session
                .sessionManagement(httpSession ->
                        httpSession.sessionCreationPolicy(SessionCreationPolicy.STATELESS))

//                // cors
//                .cors(cors -> cors.configurationSource(corsConfigurationSource()))

                // csrf
                .csrf(AbstractHttpConfigurer::disable)

                .authorizeHttpRequests(auth ->
                        auth.requestMatchers("/auth/**").permitAll().anyRequest().authenticated())

                .addFilterBefore(oidcFilter, AnonymousAuthenticationFilter.class)

                .exceptionHandling(ex -> ex
                        .authenticationEntryPoint(new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED)));

        // return
        return http.build();
    }

    @Bean
    public AuthenticationManager authenticationManager(SimpleProvider simpleProvider, KeycloakJwtConverter keycloakJwtConverter) {
        JwtAuthenticationProvider keycloakProvider = new JwtAuthenticationProvider(jwtDecoder);
        keycloakProvider.setJwtAuthenticationConverter(keycloakJwtConverter);

        return new ProviderManager(List.of(keycloakProvider, simpleProvider));
    }

    private CorsConfigurationSource corsConfigurationSource() {
        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();

        CorsConfiguration configuration = new CorsConfiguration();
        configuration.setAllowedMethods(Collections.singletonList("*"));
        configuration.setAllowedHeaders(Collections.singletonList("*"));
        configuration.setAllowCredentials(false);
        configuration.setAllowedOrigins(Collections.singletonList("*"));

        source.registerCorsConfiguration("/**", configuration);
        return source;
    }
}
