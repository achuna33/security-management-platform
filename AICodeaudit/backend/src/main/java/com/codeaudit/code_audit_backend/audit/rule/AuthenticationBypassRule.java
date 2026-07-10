package com.codeaudit.code_audit_backend.audit.rule;

import com.codeaudit.code_audit_backend.audit.taint.TaintVariable;

/**
 * 认证绕过规则
 */
public class AuthenticationBypassRule extends BaseRule {
    public AuthenticationBypassRule() {
        super(
                "认证绕过检测",
                "检测可能的认证绕过漏洞",
                "AUTHENTICATION_BYPASS",
                "HIGH"
        );
    }

    @Override
    public boolean matches(TaintVariable variable) {
        if (!variable.isTainted()) {
            return false;
        }

        // 检查变量名称是否与认证相关
        String varName = variable.getName().toLowerCase();
        if (varName.contains("auth") || varName.contains("login") || varName.contains("user") ||
            varName.contains("pass") || varName.contains("password") || varName.contains("credential")) {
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
        return "使用安全的认证机制，避免硬编码认证逻辑，实现完整的认证流程";
    }
}
