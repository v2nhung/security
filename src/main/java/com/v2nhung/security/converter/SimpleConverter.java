package com.v2nhung.security.converter;

import com.v2nhung.security.SecurityConstants;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.authentication.AuthenticationConverter;
import org.springframework.stereotype.Component;

@Component
public class SimpleConverter implements AuthenticationConverter {

    @Override
    public Authentication convert(HttpServletRequest request) {
        String header = request.getHeader(SecurityConstants.AUTHORIZATION);

        if (header == null || !header.startsWith(SecurityConstants.BEARER)) {
            return null;
        }

        String token = header.substring(SecurityConstants.BEARER.length());
        if (token.isEmpty()) {
            return null;
        }

        return new UsernamePasswordAuthenticationToken(token, null);
    }
}
