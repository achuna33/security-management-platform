package com.acme.mall.auth;

import com.acme.mall.common.BizException;
import com.acme.mall.common.CurrentUser;
import com.acme.mall.common.CurrentUserHolder;
import com.acme.mall.common.ErrorCode;
import com.acme.mall.common.RoleLabel;
import org.aspectj.lang.ProceedingJoinPoint;
import org.aspectj.lang.annotation.Around;
import org.aspectj.lang.annotation.Aspect;
import org.springframework.stereotype.Component;

/**
 * 服务层角色注解兜底：即使入口层遗漏校验，被注解的服务方法仍会按角色拦截。
 */
@Aspect
@Component
public class RoleGateAspect {

    @Around("@annotation(roleGate)")
    public Object enforce(ProceedingJoinPoint joinPoint, RoleGate roleGate) throws Throwable {
        CurrentUser user = CurrentUserHolder.require();
        for (String allowed : roleGate.value()) {
            if (user.getRole() == RoleLabel.parse(allowed)) {
                return joinPoint.proceed();
            }
        }
        throw new BizException(ErrorCode.NO_PERMISSION,
                "角色 " + user.getRole() + " 无权执行 " + joinPoint.getSignature().toShortString());
    }
}
