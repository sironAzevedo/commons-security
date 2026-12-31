package com.br.azevedo.security;

import com.br.azevedo.exception.AuthorizationException;
import com.br.azevedo.infra.cache.redis.repository.ICacheRepository;
import com.br.azevedo.model.dto.UserDTO;
import com.br.azevedo.model.enums.PerfilEnum;
import com.br.azevedo.security.audit.SecurityAuditLogger;
import com.br.azevedo.security.interceptor.AuthorizationInterceptor;
import com.br.azevedo.security.models.jwt.AppEntity;
import com.br.azevedo.security.service.impl.AppTokenValidationStrategy;
import com.br.azevedo.security.service.impl.UserTokenValidationStrategy;
import com.br.azevedo.security.strategy.TokenValidatorFactory;
import com.br.azevedo.security.utils.SecurityMetadataResolver;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.Mock;
import org.mockito.MockitoAnnotations;
import org.springframework.context.ApplicationContext;
import org.springframework.core.env.Environment;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.HandlerMapping;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

class RequireRolesAuthorizationTest {

    @Mock
    private ApplicationContext applicationContext;
    @Mock
    private Environment environment;
    @Mock
    private TokenValidatorFactory tokenValidatorFactory;
    @Mock
    private ICacheRepository cacheRepository;
    @Mock
    private SecurityAuditLogger auditLogger;
    @Mock
    private HttpServletRequest request;
    @Mock
    private HttpServletResponse response;

    private AuthorizationInterceptor interceptor;
    private static final String VALID_TX_ID = UUID.randomUUID().toString();
    private static final String BEARER = "Bearer valid.signed.jwt";

    @AdminOnly
    static class AdminController {
        public void listPrompts() {}

        @RequireRoles(value = {PerfilEnum.ROLE_ADMIN, PerfilEnum.ROLE_APPLICATION}, allowApplication = true)
        public void listUsersForBatchOrAdmin() {}
    }

    @BeforeEach
    void setUp() {
        MockitoAnnotations.openMocks(this);
        initMessageUtils();
        interceptor = new AuthorizationInterceptor(
                applicationContext,
                environment,
                tokenValidatorFactory,
                cacheRepository,
                new SecurityMetadataResolver(),
                auditLogger
        );
        when(request.getMethod()).thenReturn("GET");
        when(request.getRequestURI()).thenReturn("/v1/admin/prompts");
        when(request.getHeader("Authorization")).thenReturn(BEARER);
        when(request.getHeader("transactionid")).thenReturn(VALID_TX_ID);
    }

    private static void initMessageUtils() {
        try {
            Class<?> clazz = Class.forName("com.br.azevedo.utils.mensagemUtils.MessageUtils");
            java.lang.reflect.Field field = clazz.getDeclaredField("messageSource");
            field.setAccessible(true);
            if (field.get(null) == null) {
                org.springframework.context.MessageSource mockSource = mock(org.springframework.context.MessageSource.class);
                when(mockSource.getMessage(anyString(), any(), any())).thenAnswer(inv -> inv.getArgument(0));
                field.set(null, mockSource);
            }
        } catch (Exception ignored) {}
    }

    private HandlerMethod handler(String methodName) throws NoSuchMethodException {
        AdminController controller = new AdminController();
        return new HandlerMethod(controller, AdminController.class.getMethod(methodName));
    }

    private UserTokenValidationStrategy userStrategy(Long id, String email, List<PerfilEnum> perfis) {
        UserDTO user = new UserDTO();
        user.setId(id);
        user.setEmail(email);
        user.setPerfis(perfis);
        UserTokenValidationStrategy strategy = new UserTokenValidationStrategy();
        strategy.setObject(user);
        return strategy;
    }

    private AppTokenValidationStrategy appStrategy(List<PerfilEnum> perfis) {
        AppEntity app = new AppEntity();
        ReflectionTestUtils.setField(app, "clientId", "automacao-resgate-fatura");
        ReflectionTestUtils.setField(app, "perfis", perfis);
        ReflectionTestUtils.setField(app, "scopes", "read write");
        ReflectionTestUtils.setField(app, "origen", "https://auth.example.com/realms/managementHubServices");
        AppTokenValidationStrategy strategy = new AppTokenValidationStrategy();
        strategy.setObject(app);
        return strategy;
    }

    @Test
    @DisplayName("@AdminOnly na classe deve permitir usuário com ROLE_ADMIN")
    void adminOnly_allowsRoleAdminUser() throws Exception {
        when(tokenValidatorFactory.getStrategy(BEARER))
                .thenReturn(userStrategy(1L, "admin@example.com", List.of(PerfilEnum.ROLE_ADMIN)));

        assertTrue(interceptor.preHandle(request, response, handler("listPrompts")));
        verifyNoInteractions(auditLogger);
    }

    @Test
    @DisplayName("@AdminOnly deve bloquear usuário comum mesmo quando pathVariable email coincide")
    void adminOnly_blocksRegularUserEvenWithMatchingEmailPathVar() throws Exception {
        when(request.getAttribute(HandlerMapping.URI_TEMPLATE_VARIABLES_ATTRIBUTE))
                .thenReturn(Map.of("email", "user@example.com"));
        when(tokenValidatorFactory.getStrategy(BEARER))
                .thenReturn(userStrategy(2L, "user@example.com", List.of(PerfilEnum.ROLE_USER)));

        assertThrows(AuthorizationException.class, () ->
                interceptor.preHandle(request, response, handler("listPrompts"))
        );
        verify(auditLogger).logUnauthorizedAttempt(eq(request), anyString(), any());
    }

    @Test
    @DisplayName("@AdminOnly deve bloquear token de aplicação (type=app / ROLE_APPLICATION)")
    void adminOnly_blocksApplicationToken() throws Exception {
        when(tokenValidatorFactory.getStrategy(BEARER))
                .thenReturn(appStrategy(List.of(PerfilEnum.ROLE_APPLICATION)));

        AuthorizationException ex = assertThrows(AuthorizationException.class, () ->
                interceptor.preHandle(request, response, handler("listPrompts"))
        );
        assertTrue(ex.getMessage().contains("tokens de aplicação"));
        verify(auditLogger).logUnauthorizedAttempt(eq(request), eq(ex.getMessage()), any());
    }

    @Test
    @DisplayName("@RequireRoles no método com allowApplication=true deve sobrepor @AdminOnly da classe e permitir ROLE_APPLICATION")
    void methodRequireRoles_overridesClassAdminOnly_andAllowsApplication() throws Exception {
        when(tokenValidatorFactory.getStrategy(BEARER))
                .thenReturn(appStrategy(List.of(PerfilEnum.ROLE_APPLICATION)));

        assertTrue(interceptor.preHandle(request, response, handler("listUsersForBatchOrAdmin")));
    }

    @Test
    @DisplayName("@RequireRoles com allowApplication=true deve continuar bloqueando usuário comum (ROLE_USER)")
    void methodRequireRoles_stillBlocksRegularUser() throws Exception {
        when(tokenValidatorFactory.getStrategy(BEARER))
                .thenReturn(userStrategy(3L, "comum@example.com", List.of(PerfilEnum.ROLE_USER)));

        assertThrows(AuthorizationException.class, () ->
                interceptor.preHandle(request, response, handler("listUsersForBatchOrAdmin"))
        );
    }

    @Test
    @DisplayName("@AdminOnly deve ignorar publicPaths configurados no @EnableSecurity global")
    void adminOnly_cannotBeBypassedByPublicPaths() throws Exception {
        @EnableSecurity(publicPaths = {"/v1/admin/.*"})
        class MainApp {}

        when(applicationContext.getBeansWithAnnotation(EnableSecurity.class))
                .thenReturn(Map.of("mainApp", new MainApp()));
        when(tokenValidatorFactory.getStrategy(BEARER))
                .thenReturn(userStrategy(4L, "user@example.com", List.of(PerfilEnum.ROLE_USER)));

        assertThrows(AuthorizationException.class, () ->
                interceptor.preHandle(request, response, handler("listPrompts"))
        );
    }
}
