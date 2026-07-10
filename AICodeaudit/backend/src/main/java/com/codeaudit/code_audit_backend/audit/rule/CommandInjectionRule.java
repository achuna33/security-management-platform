package com.codeaudit.code_audit_backend.audit.rule;

import com.codeaudit.code_audit_backend.audit.taint.TaintVariable;

/**
 * 命令注入规则
 */
public class CommandInjectionRule extends BaseRule {
    public CommandInjectionRule() {
        super(
                "命令注入检测",
                "检测可能的命令注入漏洞",
                "COMMAND_INJECTION",
                "CRITICAL"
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

        // 检查变量名称是否与命令执行相关
        String varName = variable.getName().toLowerCase();
        if (varName.contains("cmd") || varName.contains("command") || varName.contains("exec") ||
            varName.contains("shell") || varName.contains("system") || varName.contains("process")) {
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
        return "避免使用用户输入执行系统命令，使用白名单限制可执行的命令，使用安全的API";
    }
}
