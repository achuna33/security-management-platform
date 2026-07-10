package com.codeaudit.code_audit_backend.audit.rule;

import com.codeaudit.code_audit_backend.audit.taint.TaintVariable;

/**
 * 反序列化规则
 */
public class DeserializationRule extends BaseRule {
    public DeserializationRule() {
        super(
                "反序列化检测",
                "检测可能的不安全反序列化漏洞",
                "INSECURE_DESERIALIZATION",
                "HIGH"
        );
    }

    @Override
    public boolean matches(TaintVariable variable) {
        if (!variable.isTainted()) {
            return false;
        }

        // 检查变量类型是否为对象
        if (!variable.getType().equals("Object") && !variable.getType().equals("byte[]") &&
            !variable.getType().equals("InputStream")) {
            return false;
        }

        // 检查变量名称是否与反序列化相关
        String varName = variable.getName().toLowerCase();
        if (varName.contains("serial") || varName.contains("deserial") || varName.contains("object") ||
            varName.contains("data") || varName.contains("input") || varName.contains("stream")) {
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
        return "使用安全的反序列化库，验证输入数据，限制反序列化的类范围";
    }
}
