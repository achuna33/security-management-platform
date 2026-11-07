package com.codeaudit.code_audit_backend.controller;

import org.junit.jupiter.api.Test;
import org.springframework.security.access.prepost.PreAuthorize;

import java.lang.reflect.Method;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 2026-11-06 权限排查回归：系统级配置写接口的 @PreAuthorize 门禁契约。
 *
 * <p>背景：PUT /api/ai-audit/model-config 落系统级模型选择（注册表激活时经
 * registryCompat 直写用途绑定——与 AiModelSettingsController.PUT /settings 同一能力面），
 * 此前无任何角色门禁，普通 USER 可改全局审计/RAG 模型；而同能力邻居要求
 * ROLE_SUPER_ADMIN/ROLE_ADMIN。前端唯一调用方 AgentModelSetupModal 为死代码
 * （TODO-090 配置入口已收敛），加门不破坏任何活路径。</p>
 *
 * <p>本测试用反射断言注解存在（方法级门禁契约，防回归移除）；端到端语义由
 * @EnableGlobalMethodSecurity(prePostEnabled) 全局开关承载（SecurityConfig）。</p>
 */
class ModelConfigGuardContractTest {

    private static String preAuthorizeValue(Class<?> controller, String method, Class<?>... params)
            throws NoSuchMethodException {
        Method m = controller.getDeclaredMethod(method, params);
        PreAuthorize annotation = m.getAnnotation(PreAuthorize.class);
        return annotation == null ? null : annotation.value();
    }

    @Test
    void 系统级模型选择写接口须要求管理员角色() throws Exception {
        String value = preAuthorizeValue(ModelConfigController.class, "saveConfig", java.util.Map.class);
        assertNotNull(value, "PUT /api/ai-audit/model-config 是系统级配置写，必须有 @PreAuthorize 门禁");
        assertTrue(value.contains("ROLE_SUPER_ADMIN") && value.contains("ROLE_ADMIN"),
                "门禁口径须与同能力邻居 AiModelSettingsController 一致（SUPER_ADMIN/ADMIN）: " + value);
    }
}
