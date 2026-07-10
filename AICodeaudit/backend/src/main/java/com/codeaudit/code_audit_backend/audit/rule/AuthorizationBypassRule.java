package com.codeaudit.code_audit_backend.audit.rule;

import com.codeaudit.code_audit_backend.audit.taint.TaintVariable;

/**
 * 授权绕过规则
 */
public class AuthorizationBypassRule extends BaseRule {
    public AuthorizationBypassRule() {
        super(
                "授权绕过检测",
                "检测可能的授权绕过漏洞",
                "AUTHORIZATION_BYPASS",
                "HIGH"
        );
    }

    @Override
    public boolean matches(TaintVariable variable) {
        if (!variable.isTainted()) {
            return false;
        }

        // 检查变量名称是否与授权相关
        String varName = variable.getName().toLowerCase();
        if (varName.contains("role") || varName.contains("permission") || varName.contains("access") ||
            varName.contains("authorize") || varName.contains("auth") || varName.contains("admin")) {
            return true;
        }

        // 检查变量来源是否为用户输入
        if (variable.getSource() != null) {
            String sourceType = variable.getSource().getType().name();
            return sourceType.equals("HTTP_PARAMETER") || sourceType.equals("HTTP_BODY") ||
                   sourceType.equals("HTTP_HEADER") || sourceType.equals("COOKIE");
        }

        return false;
    }

    @Override
    public String getRecommendation() {
        return "实现基于角色的访问控制，避免硬编码授权逻辑，使用安全的授权框架";
    }
}
