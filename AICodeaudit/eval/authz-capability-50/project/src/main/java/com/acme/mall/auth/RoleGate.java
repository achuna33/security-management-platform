package com.acme.mall.auth;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * 声明接口或服务方法允许执行的角色，value 中列出的角色任一命中即可。
 * Web 层由角色拦截器统一读取，服务层由切面兜底。
 */
@Target({ElementType.METHOD, ElementType.TYPE})
@Retention(RetentionPolicy.RUNTIME)
public @interface RoleGate {

    String[] value();
}
