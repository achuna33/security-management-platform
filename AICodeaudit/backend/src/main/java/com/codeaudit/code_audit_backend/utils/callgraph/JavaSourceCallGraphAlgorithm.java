package com.codeaudit.code_audit_backend.utils.callgraph;

import com.codeaudit.code_audit_backend.utils.MethodCallGraphGenerator;

import java.util.Map;

/**
 * Java 源码调用图算法策略。
 */
public interface JavaSourceCallGraphAlgorithm {

    /**
     * 用于日志与配置展示的算法名（如 JavaParser / AST）。
     */
    String name();

    /**
     * 为当前文件创建调用图生成器实例。
     *
     * @param sharedGlobalIndex Java 源码 Phase 1 预扫描得到的全局声明索引
     */
    MethodCallGraphGenerator createGenerator(Map<String, String> sharedGlobalIndex);
}
