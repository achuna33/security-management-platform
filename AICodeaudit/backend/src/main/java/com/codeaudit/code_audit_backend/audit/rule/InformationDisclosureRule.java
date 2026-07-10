package com.codeaudit.code_audit_backend.audit.rule;

import com.codeaudit.code_audit_backend.audit.taint.TaintVariable;

/**
 * 敏感信息泄露规则
 */
public class InformationDisclosureRule extends BaseRule {
    public InformationDisclosureRule() {
        super(
                "敏感信息泄露检测",
                "检测可能的敏感信息泄露漏洞",
                "INFORMATION_DISCLOSURE",
                "LOW"
        );
    }

    @Override
    public boolean matches(TaintVariable variable) {
        if (!variable.isTainted()) {
            return false;
        }

        // 检查变量类型是否为字符串
        if (!variable.getType().equals("String")) {
            return false;
        }

        // 检查变量名称是否与敏感信息相关
        String varName = variable.getName().toLowerCase();
        if (varName.contains("password") || varName.contains("pwd") || varName.contains("secret") ||
            varName.contains("key") || varName.contains("token") || varName.contains("api") ||
            varName.contains("auth") || varName.contains("credential") || varName.contains("log")) {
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
        return "避免在日志中记录敏感信息，对敏感数据进行加密存储，使用安全的认证机制";
    }
}
