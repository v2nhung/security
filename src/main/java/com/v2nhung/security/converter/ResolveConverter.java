package com.v2nhung.security.converter;

import com.v2nhung.security.SecurityConstants;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Component;

@Component
@RequiredArgsConstructor
public class ResolveConverter {

    private final KeycloakConverter keycloakConverter;
    private final SimpleConverter simpleConverter;

    public Authentication convert(HttpServletRequest request) {
        String header = request.getHeader(SecurityConstants.AUTHORIZATION_GRANTED_MODE);

        if (header == null) {
            return keycloakConverter.convert(request);
        }

        if (SecurityConstants.SIMPLE_FLOW.equals(header)) {
            return simpleConverter.convert(request);
        }

        // default
        return keycloakConverter.convert(request);
    }
}
