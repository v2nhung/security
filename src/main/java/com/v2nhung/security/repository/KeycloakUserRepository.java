package com.v2nhung.security.repository;

import org.springframework.security.core.GrantedAuthority;

import java.util.List;

public interface KeycloakUserRepository {

    List<GrantedAuthority> loadUserByKeycloakId(String keycloakId);
}
