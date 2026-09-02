package com.codeaudit.code_audit_backend.utils.callgraph;

import com.codeaudit.code_audit_backend.utils.MethodCallGraphGenerator;

import java.util.Map;

/**
 * 现有 JavaParser 调用图算法（兼容默认实现）。
 */
public class JavaParserCallGraphAlgorithm implements JavaSourceCallGraphAlgorithm {

    @Override
    public String name() {
        return "JavaParser";
    }

    @Override
    public MethodCallGraphGenerator createGenerator(Map<String, String> sharedGlobalIndex) {
        return new MethodCallGraphGenerator(sharedGlobalIndex);
    }
}
