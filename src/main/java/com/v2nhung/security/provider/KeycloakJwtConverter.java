package com.v2nhung.security.provider;

import com.v2nhung.security.repository.KeycloakUserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.core.convert.converter.Converter;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Component;

import java.util.List;

@Component
@RequiredArgsConstructor
public class KeycloakJwtConverter implements Converter<Jwt, AbstractAuthenticationToken> {

    private final KeycloakUserRepository keycloakUserRepository;

    @Override
    public AbstractAuthenticationToken convert(Jwt jwt) {
        String keycloakId = jwt.getClaims().get("sub").toString();

        List<GrantedAuthority> authorities = keycloakUserRepository
                .loadUserByKeycloakId(keycloakId);

        return new JwtAuthenticationToken(jwt, authorities);
    }
}
