package com.codeaudit.code_audit_backend.audit.rule;

import com.codeaudit.code_audit_backend.audit.taint.TaintVariable;

/**
 * 路径遍历规则
 */
public class PathTraversalRule extends BaseRule {
    public PathTraversalRule() {
        super(
                "路径遍历检测",
                "检测可能的路径遍历漏洞",
                "PATH_TRAVERSAL",
                "MEDIUM"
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

        // 检查变量名称是否与文件路径相关
        String varName = variable.getName().toLowerCase();
        if (varName.contains("path") || varName.contains("file") || varName.contains("dir") ||
            varName.contains("directory") || varName.contains("filename") || varName.contains("filepath")) {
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
        return "对文件路径进行严格验证，使用白名单限制可访问的路径，避免直接使用用户输入构建文件路径";
    }
}
