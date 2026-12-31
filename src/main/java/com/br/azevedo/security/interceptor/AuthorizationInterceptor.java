package com.br.azevedo.security.interceptor;

import com.br.azevedo.exception.ApplicationException;
import com.br.azevedo.exception.AuthenticationException;
import com.br.azevedo.exception.NotFoundException;
import com.br.azevedo.infra.cache.redis.repository.ICacheRepository;
import com.br.azevedo.security.EnableSecurity;
import com.br.azevedo.security.JwtSecurity;
import com.br.azevedo.security.RequireRoles;
import com.br.azevedo.security.audit.SecurityAuditLogger;
import com.br.azevedo.security.service.ScannerProtectionService;
import com.br.azevedo.security.strategy.TokenValidatorFactory;
import com.br.azevedo.security.utils.SecurityMetadataResolver;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang3.StringUtils;
import org.checkerframework.checker.nullness.qual.NonNull;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.ApplicationContext;
import org.springframework.core.env.Environment;
import org.springframework.http.HttpMethod;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.HandlerInterceptor;
import org.springframework.web.servlet.resource.ResourceHttpRequestHandler;

import static com.br.azevedo.security.utils.Constantes.AUTHORIZATION;
import static com.br.azevedo.security.utils.Constantes.TRANSACTION_ID;
import static com.br.azevedo.security.utils.Constantes.UUID_REGEX_PATTERN;

/**
 * Interceptor de autorização do Spring MVC responsável por centralizar a validação de segurança
 * com base na anotação {@link EnableSecurity}.
 *
 * <p><b>Regra de Funcionamento e Precedência:</b></p>
 * <ol>
 *   <li><b>Proteção contra Scanners e Blacklist:</b> Requisições maliciosas conhecidas (.php, /wp-admin)
 *       ou IPs bloqueados são mitigadas imediatamente via {@link ScannerProtectionService}.</li>
 *   <li><b>Requisições OPTIONS:</b> Liberadas automaticamente para suporte a CORS pre-flight.</li>
 *   <li><b>Recursos Estáticos e Rotas Inexistentes:</b> {@link ResourceHttpRequestHandler} é liberado
 *       sem exigir autenticação para que o Spring MVC responda 404 Not Found ou sirva o recurso.</li>
 *   <li><b>Endpoints Públicos:</b> Se o endpoint for considerado público via {@link #isPublicUrl(String)},
 *       ou pelas propriedades {@code publicPaths} / {@code publicMethods} da anotação (global ou método),
 *       a requisição é liberada sem validação de autorização.</li>
 *   <li><b>Anotação Global:</b> Se {@link EnableSecurity} estiver presente na classe principal/configuração
 *       da aplicação, a segurança é ativa para TODOS os controllers/endpoints não públicos.</li>
 *   <li><b>Anotação por Método:</b> Se {@link EnableSecurity} NÃO estiver na classe principal, apenas
 *       métodos ou controllers explicitamente anotados com {@link EnableSecurity} exigirão validação de autorização.
 *       Endpoints não anotados permanecem abertos.</li>
 *   <li><b>Auditoria:</b> Em caso de rejeição (falha no token ou falta de transação), é registrado log de auditoria
 *       via {@link SecurityAuditLogger} sem exposição de dados sensíveis.</li>
 * </ol>
 */
@Slf4j
@Component
@ConditionalOnProperty(
        value = {"security.enabled"},
        havingValue = "true"
)
public class AuthorizationInterceptor implements HandlerInterceptor {

    private JwtSecurity jwtService;
    private final ApplicationContext applicationContext;
    private final TokenValidatorFactory tokenValidatorFactory;
    private HttpServletRequest request;
    private final ICacheRepository cacheRepository;

    private final SecurityMetadataResolver metadataResolver;
    private final SecurityAuditLogger auditLogger;
    private final ScannerProtectionService scannerProtectionService;

    @Autowired
    public AuthorizationInterceptor(
            ApplicationContext applicationContext,
            Environment environment,
            TokenValidatorFactory tokenValidatorFactory,
            ICacheRepository cacheRepository,
            @Autowired(required = false) SecurityMetadataResolver metadataResolver,
            @Autowired(required = false) SecurityAuditLogger auditLogger,
            @Autowired(required = false) ScannerProtectionService scannerProtectionService) {
        this.applicationContext = applicationContext;
        this.tokenValidatorFactory = tokenValidatorFactory;
        this.cacheRepository = cacheRepository;
        this.metadataResolver = metadataResolver != null ? metadataResolver : new SecurityMetadataResolver();
        this.auditLogger = auditLogger != null ? auditLogger : new SecurityAuditLogger();
        this.scannerProtectionService = scannerProtectionService != null ? scannerProtectionService : new ScannerProtectionService(environment);
        this.enabledSecurity(environment);
    }

    public AuthorizationInterceptor(
            ApplicationContext applicationContext,
            Environment environment,
            TokenValidatorFactory tokenValidatorFactory,
            ICacheRepository cacheRepository,
            SecurityMetadataResolver metadataResolver,
            SecurityAuditLogger auditLogger) {
        this(applicationContext, environment, tokenValidatorFactory, cacheRepository, metadataResolver, auditLogger, null);
    }

    public AuthorizationInterceptor(
            ApplicationContext applicationContext,
            Environment environment,
            TokenValidatorFactory tokenValidatorFactory,
            ICacheRepository cacheRepository) {
        this(applicationContext, environment, tokenValidatorFactory, cacheRepository, null, null, null);
    }

    @Override
    public boolean preHandle(@NonNull HttpServletRequest request,
                             @NonNull HttpServletResponse response,
                             @NonNull Object handler) {

        this.request = request;

        // 1. Proteção contra Scanners de Vulnerabilidade e Blacklist de IPs (WAF leve)
        if (scannerProtectionService != null && !scannerProtectionService.isAllowed(request, response)) {
            return false;
        }

        // 2. Requisições OPTIONS (CORS) sempre permitidas
        if (isOptionsRequest(request)) {
            return true;
        }

        // 3. Recursos estáticos e rotas sem Controller (ResourceHttpRequestHandler) não passam por validação de token
        if (handler instanceof ResourceHttpRequestHandler) {
            return true;
        }

        // 4. Resolver metadados das anotações global, local (@EnableSecurity) e RBAC (@RequireRoles / @AdminOnly)
        EnableSecurity globalSecurity = metadataResolver.getGlobalSecurityAnnotation(this.applicationContext);
        EnableSecurity localSecurity = metadataResolver.getLocalSecurityAnnotation(handler);
        RequireRoles requiredRoles = metadataResolver.getRequiredRoles(handler);

        // 5. Verificar se é uma requisição pública (pelo sistema, publicPaths ou publicMethods)
        // Endpoints explicitamente anotados com @RequireRoles / @AdminOnly nunca são tratados como públicos.
        if (requiredRoles == null && metadataResolver.isPublicRequest(request, handler, globalSecurity, localSecurity)) {
            return true;
        }

        // 6. Determinar se a segurança está ativa para este endpoint
        boolean isSecurityActive = (globalSecurity != null) || (localSecurity != null) || (requiredRoles != null);
        if (!isSecurityActive) {
            // Endpoint não possui anotação e segurança global não está ativa -> Permite acesso aberto
            return true;
        }

        // 7. Validar autorização do token (incluindo RBAC) e transactionid para endpoint protegido
        try {
            validateAuthorization(request.getHeader(AUTHORIZATION), request, requiredRoles);
            validateTransactionId(request.getHeader(TRANSACTION_ID));
        } catch (Exception ex) {
            auditLogger.logUnauthorizedAttempt(request, ex.getMessage(), null);
            throw ex;
        }

        return true;
    }

    private void enabledSecurity(Environment environment) {
        try {
            log.info("Ativando a Segurança");
            this.jwtService = new JwtSecurity(this.request, tokenValidatorFactory);
            log.info("Segurança ativada");
        } catch (Exception e) {
            log.error("Não foi possivel habilitar a segurança: {}", e.getMessage());
            throw new ApplicationException("Não foi possivel habilitar a segurança", e);
        }
    }

    private void validateAuthorization(String authorization, HttpServletRequest request, RequireRoles requiredRoles) {
        if (StringUtils.isEmpty(authorization)) {
            log.warn("Token não foi enviado");
            throw new AuthenticationException("The access token was not informed.");
        }

        jwtService.validateAuthorization(authorization, request, requiredRoles);
    }

    private boolean isOptionsRequest(HttpServletRequest request) {
        return HttpMethod.OPTIONS.name().equals(request.getMethod());
    }

    public boolean isPublicUrl(String url) {
        EnableSecurity globalSecurity = metadataResolver.getGlobalSecurityAnnotation(this.applicationContext);
        return metadataResolver.isPublicUrl(url, globalSecurity);
    }

    private void validateTransactionId(String transactionId) {
        if (StringUtils.isEmpty(transactionId)) {
            log.warn("The transactionid header is required.");
            throw new NotFoundException("The transactionid header is required.");
        } else if (!UUID_REGEX_PATTERN.matcher(transactionId).matches()){
            log.warn("The transactionid [{}] invalid.", transactionId);
            throw new NotFoundException("Invalid transactionid.");
        }
    }
}

