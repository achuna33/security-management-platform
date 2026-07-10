package com.codeaudit.code_audit_backend.audit.rule;

import com.codeaudit.code_audit_backend.audit.taint.TaintVariable;

/**
 * XSS规则
 */
public class XssRule extends BaseRule {
    public XssRule() {
        super(
                "XSS检测",
                "检测可能的跨站脚本漏洞",
                "XSS",
                "HIGH"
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

        // 检查变量名称是否与HTML/JS相关
        String varName = variable.getName().toLowerCase();
        if (varName.contains("html") || varName.contains("js") || varName.contains("script") ||
            varName.contains("body") || varName.contains("content") || varName.contains("text") ||
            varName.contains("input") || varName.contains("output") || varName.contains("param")) {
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
        return "对用户输入进行适当的HTML转义，使用安全的模板引擎，避免直接拼接HTML代码";
    }
}
