package com.codeaudit.code_audit_backend.audit.ai.lang;

import com.codeaudit.code_audit_backend.audit.ai.CallChainFrame;

import java.util.List;

/**
 * 补码点名 hint → 链上帧的语言 SPI。
 *
 * <p>一门语言一族实现；调度入口见 {@link MethodHintResolvers}。
 * 设计见 docs/multi-language-dify-audit-dsl-design.md §6 / §15.1。
 */
public interface MethodHintResolver {

    /** 该实现是否承接此语言上下文或 hint 形态。 */
    boolean supports(String language, String hint);

    /**
     * 解析 hint 为链上帧；miss 或歧义拒猜返回 null。
     *
     * @param methodHint 模型回填的 requested_methods 项
     * @param scope      链帧 + related 帧搜索范围
     */
    CallChainFrame resolveFrame(String methodHint, List<CallChainFrame> scope);

    /**
     * 归档回退候选签名变体（语言相关；Go 与 Java 互斥）。
     *
     * @param hint           原始 hint
     * @param chainClassFqns 链上已出现的顶层类 FQN（Java 用；Go 可忽略）
     */
    List<String> fallbackCandidates(String hint, Iterable<String> chainClassFqns);
}
