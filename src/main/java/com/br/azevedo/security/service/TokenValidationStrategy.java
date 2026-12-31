package com.br.azevedo.security.service;

import com.br.azevedo.security.RequireRoles;
import jakarta.servlet.http.HttpServletRequest;

public interface TokenValidationStrategy {
    void validate(HttpServletRequest request);

    /**
     * Valida o token considerando restrições explícitas de perfis definidas via {@link RequireRoles}
     * (ou meta-anotações como {@link com.br.azevedo.security.AdminOnly}).
     */
    default void validate(HttpServletRequest request, RequireRoles requiredRoles) {
        validate(request);
    }

    boolean supports(Object token);

    void setObject(Object user);
}
