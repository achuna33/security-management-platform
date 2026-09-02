package com.codeaudit.code_audit_backend.audit.rule;

import com.codeaudit.code_audit_backend.audit.taint.TaintVariable;

/**
 * XXE规则
 */
public class XxeRule extends BaseRule {
    public XxeRule() {
        super(
                "XXE检测",
                "检测可能的XML外部实体漏洞",
                "XXE",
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

        // 检查变量名称是否与XML相关
        String varName = variable.getName().toLowerCase();
        if (varName.contains("xml") || varName.contains("parser") || varName.contains("document") ||
            varName.contains("input") || varName.contains("stream") || varName.contains("config")) {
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
        return "禁用XML外部实体，使用安全的XML解析器配置，验证XML输入";
    }
}
