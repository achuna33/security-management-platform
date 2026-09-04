package com.codeaudit.code_audit_backend.audit.cpg.taint;

/**
 * 单跳污点绑定/续链失败的具体原因（Phase A 可观测性）。
 *
 * <p>用于逐跳诊断与扫描级断因分布统计，回答"链为什么在这里断/降级"：</p>
 * <ul>
 *   <li>{@link #EMPTY_INDICES}：本跳命中下一跳调用但收集不到污染实参索引（词法匹配失败）；</li>
 *   <li>{@link #CLASS_NAME_MISMATCH}：方法名匹配但类名双失配（接口→实现类、this/super、裸静态名），
 *       含软化续链（有 argIndex 证据时允许续链但降信）；</li>
 *   <li>{@link #LEXICAL_SUFFIX_MISS}：数据流中完全找不到指向下一跳方法的调用关系；</li>
 *   <li>{@link #OVERLOAD_SKIP}：方法体过滤（签名漂移/重载）导致整跳无可分析方法；</li>
 *   <li>{@link #PARSE_DEGRADED}：JavaParser 解析降级（TT-05），证据缺失而非真实不可达；</li>
 *   <li>{@link #SANITIZER}：污点在净化调用处被截断（TT-01）。</li>
 * </ul>
 */
public enum TaintBindingCause {
    NONE,
    EMPTY_INDICES,
    CLASS_NAME_MISMATCH,
    LEXICAL_SUFFIX_MISS,
    OVERLOAD_SKIP,
    PARSE_DEGRADED,
    SANITIZER
}
