package com.codeaudit.code_audit_backend.audit.rule;

import com.codeaudit.code_audit_backend.audit.taint.TaintVariable;

/**
 * CSRF规则
 */
public class CsrfRule extends BaseRule {
    public CsrfRule() {
        super(
                "CSRF检测",
                "检测可能的跨站请求伪造漏洞",
                "CSRF",
                "MEDIUM"
        );
    }

    @Override
    public boolean matches(TaintVariable variable) {
        if (!variable.isTainted()) {
            return false;
        }

        // 检查变量名称是否与CSRF相关
        String varName = variable.getName().toLowerCase();
        if (varName.contains("csrf") || varName.contains("token") || varName.contains("session") ||
            varName.contains("request") || varName.contains("form") || varName.contains("post")) {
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
        return "使用CSRF令牌，验证请求来源，实现适当的会话管理";
    }
}
