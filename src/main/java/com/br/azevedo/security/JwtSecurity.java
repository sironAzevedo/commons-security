package com.br.azevedo.security;

import com.br.azevedo.exception.AuthenticationException;
import com.br.azevedo.exception.AuthorizationException;
import com.br.azevedo.security.service.TokenValidationStrategy;
import com.br.azevedo.security.strategy.TokenValidatorFactory;
import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang3.StringUtils;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import static org.apache.commons.lang3.ObjectUtils.isEmpty;

@Slf4j
@Component
public class JwtSecurity {

    @Value("${security.scopes:#{null}}")
    private String scopes;

    private final HttpServletRequest request;
    private final TokenValidatorFactory tokenValidatorFactory;
    private static final String EMPTY_SPACE = " ";
    private static final Integer TOKEN_INDEX = 1;

    public JwtSecurity(HttpServletRequest request,
                       TokenValidatorFactory tokenValidatorFactory) {
        this.request = request;
        this.tokenValidatorFactory = tokenValidatorFactory;
    }

    public void validateAuthorization(String token) {
        validateAuthorization(token, this.request);
    }

    public void validateAuthorization(String token, HttpServletRequest currentRequest) {
        validateAuthorization(token, currentRequest, null);
    }

    public void validateAuthorization(String token, HttpServletRequest currentRequest, RequireRoles requiredRoles) {
        try {
            TokenValidationStrategy strategy = tokenValidatorFactory.getStrategy(token);
            HttpServletRequest targetRequest = currentRequest != null ? currentRequest : this.request;
            if (requiredRoles != null) {
                strategy.validate(targetRequest, requiredRoles);
            } else {
                strategy.validate(targetRequest);
            }
        }

//        catch (ExpiredJwtException e) {
//            log.error("Token expirado");
//            throw new AuthenticationException("Token expirado");
//        }

        catch (AuthorizationException | AuthenticationException ex) {
            throw ex;
        }
        catch (Exception ex) {
            log.warn("Erro ao validar o token: {}", ex.getMessage());
            var msg = StringUtils.defaultIfBlank(ex.getMessage(), "Error while trying to proccess the Access Token.");
            throw new AuthenticationException(msg);
        }
    }

    private static String extractToken(String token) {
        if (isEmpty(token)) {
            throw new AuthenticationException("The access token was not informed.");
        }
        if (token.contains(EMPTY_SPACE)) {
            return token.split(EMPTY_SPACE)[TOKEN_INDEX];
        }
        return token;
    }
}
