package com.v2nhung.security.provider;

import com.v2nhung.security.repository.KeycloakUserRepository;
import lombok.AllArgsConstructor;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.stereotype.Component;

import java.util.List;

@Component
@AllArgsConstructor
public class SimpleProvider implements AuthenticationProvider {

    private final KeycloakUserRepository keycloakUserRepository;

    @Override
    public Authentication authenticate(Authentication authentication) throws AuthenticationException {
        UsernamePasswordAuthenticationToken token = (UsernamePasswordAuthenticationToken) authentication;
        String keycloakId = token.getPrincipal().toString();

        List<GrantedAuthority> grantedAuthorities = keycloakUserRepository.loadUserByKeycloakId(keycloakId);

        return new UsernamePasswordAuthenticationToken(keycloakId, null, grantedAuthorities);
    }

    @Override
    public boolean supports(Class<?> authentication) {
        return UsernamePasswordAuthenticationToken.class.isAssignableFrom(authentication);
    }
}
