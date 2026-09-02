package com.codeaudit.code_audit_backend.audit.taint;

import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 污点追踪器接口
 * 用于跟踪不可信数据在代码中的传播路径
 */
public interface TaintTracker {
    /**
     * 初始化污点追踪器
     */
    void initialize();

    /**
     * 标记污点来源
     * @param source 污点来源
     */
    void markSource(TaintSource source);

    /**
     * 跟踪污点传播
     * @param from 来源变量
     * @param to 目标变量
     */
    void trackPropagation(TaintVariable from, TaintVariable to);

    /**
     * 分析方法中的污点传播
     * @param methodSignature 方法签名
     * @param code 方法代码
     * @return 方法中的污点变量列表
     */
    List<TaintVariable> analyzeMethod(String methodSignature, String code);

    /**
     * 检测潜在的安全漏洞
     * @param sink 敏感操作
     * @param variables 变量列表
     * @return 检测到的漏洞列表
     */
    List<TaintVulnerability> detectVulnerabilities(TaintSink sink, List<TaintVariable> variables);

    /**
     * 获取所有污点变量
     * @return 污点变量集合
     */
    Set<TaintVariable> getTaintedVariables();

    /**
     * 获取污点传播路径
     * @param variable 变量
     * @return 传播路径列表
     */
    List<TaintPath> getTaintPaths(TaintVariable variable);

    /**
     * 重置污点追踪器
     */
    void reset();
}
