package com.br.azevedo.security;

import com.br.azevedo.model.enums.PerfilEnum;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Restringe o acesso a um controller ou endpoint específico aos perfis ({@link PerfilEnum}) declarados.
 *
 * <p><b>Regras de Autorização:</b></p>
 * <ul>
 *   <li>Pode ser aplicada na classe do Controller (protege todos os endpoints) ou diretamente
 *   em um método (tem precedência sobre a anotação da classe).</li>
 *   <li>Por padrão ({@link #allowApplication()} = {@code false}), tokens de aplicação ({@code type=app})
 *   são rejeitados com {@code AuthorizationException} (HTTP 403), mesmo que possuam {@code ROLE_APPLICATION}.</li>
 *   <li>Para endpoints que também podem ser consumidos por serviços automatizados (ex: batch),
 *   declare {@code allowApplication = true} e inclua {@link PerfilEnum#ROLE_APPLICATION} em {@link #value()}.</li>
 *   <li>A presença desta anotação ativa a validação de segurança para o endpoint mesmo sem {@link EnableSecurity} global.</li>
 * </ul>
 *
 * @see AdminOnly
 */
@Documented
@Target({ElementType.TYPE, ElementType.METHOD})
@Retention(RetentionPolicy.RUNTIME)
public @interface RequireRoles {

    /**
     * Lista de perfis permitidos (basta o token possuir ao menos um deles).
     */
    PerfilEnum[] value();

    /**
     * Define se tokens de aplicação (Service Account, {@code type=app}) podem acessar o endpoint.
     * Padrão: {@code false} (bloqueado).
     */
    boolean allowApplication() default false;
}
