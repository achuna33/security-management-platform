package com.codeaudit.code_audit_backend.audit.rule;

import com.codeaudit.code_audit_backend.audit.taint.TaintVariable;

/**
 * SQL注入规则
 */
public class SqlInjectionRule extends BaseRule {
    public SqlInjectionRule() {
        super(
                "SQL注入检测",
                "检测可能的SQL注入漏洞",
                "SQL_INJECTION",
                "HIGH"
        );
    }

    @Override
    public boolean matches(TaintVariable variable) {
        if (!variable.isTainted()) {
            return false;
        }

        // 检查变量类型是否为字符串
        if (!variable.getType().equals("String") && !variable.getType().equals("Object")) {
            return false;
        }

        // 检查变量名称是否与SQL相关
        String varName = variable.getName().toLowerCase();
        if (varName.contains("sql") || varName.contains("query") || varName.contains("statement") ||
            varName.contains("stmt") || varName.contains("query") || varName.contains("param")) {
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
        return "使用参数化查询或预编译语句，避免直接拼接SQL语句";
    }
}
