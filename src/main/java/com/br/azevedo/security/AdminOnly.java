package com.br.azevedo.security;

import com.br.azevedo.model.enums.PerfilEnum;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Meta-anotação de atalho para restringir controllers ou endpoints exclusivamente a usuários
 * administradores humanos com perfil {@link PerfilEnum#ROLE_ADMIN}.
 *
 * <p>Equivalente a {@code @RequireRoles(value = {PerfilEnum.ROLE_ADMIN}, allowApplication = false)}.</p>
 *
 * @see RequireRoles
 */
@Documented
@Target({ElementType.TYPE, ElementType.METHOD})
@Retention(RetentionPolicy.RUNTIME)
@RequireRoles(value = {PerfilEnum.ROLE_ADMIN}, allowApplication = false)
public @interface AdminOnly {
}
