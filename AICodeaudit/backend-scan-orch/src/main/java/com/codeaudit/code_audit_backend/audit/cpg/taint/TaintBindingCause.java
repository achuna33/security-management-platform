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
 *   <li>{@link #SANITIZER}：污点在净化调用处被截断（TT-01）；</li>
 *   <li>{@link #MISSING_CLASS_SOURCE}：当前跳方法所属类源码/字节码在制品中缺失（证据缺失）；</li>
 *   <li>{@link #CHAIN_INCOMPLETE}：调用图关系路径存在无法解析的节点，链路不完整未执行逐跳追踪；</li>
 *   <li>{@link #NODE_ID_INVALID}：调用链节点标识格式异常（无类名分隔符等），无法定位类；</li>
 *   <li>{@link #ANALYSIS_ERROR}：链级分析异常（反编译失败/解析边界等），按 INCONCLUSIVE 降级。</li>
 * </ul>
 *
 * <p>口径（2026-09-05 整改）：{@link #isEngineLimit()} 为 true 的断因表示
 * "证据缺失≠真实不可达"——verdict 层不得据此判 NOT_REACHABLE（改判 INCONCLUSIVE），
 * 置信度层可对剩余进度给予 {@code ENGINE_LIMIT_GAP_CREDIT} 补偿（仅 Web 入口）。</p>
 */
public enum TaintBindingCause {
    NONE,
    EMPTY_INDICES,
    CLASS_NAME_MISMATCH,
    LEXICAL_SUFFIX_MISS,
    OVERLOAD_SKIP,
    PARSE_DEGRADED,
    SANITIZER,
    MISSING_CLASS_SOURCE,
    CHAIN_INCOMPLETE,
    NODE_ID_INVALID,
    ANALYSIS_ERROR;

    /**
     * 是否引擎/制品局限类断因：链在这里断是因为"看不见证据"，而非"看见了污点确实没流过去"。
     * 这类断链不构成不可达结论（verdict 保持 INCONCLUSIVE），且参与置信度断因补偿。
     */
    public boolean isEngineLimit() {
        switch (this) {
            case EMPTY_INDICES:
            case CLASS_NAME_MISMATCH:
            case LEXICAL_SUFFIX_MISS:
            case OVERLOAD_SKIP:
            case PARSE_DEGRADED:
            case MISSING_CLASS_SOURCE:
            case CHAIN_INCOMPLETE:
            case NODE_ID_INVALID:
            case ANALYSIS_ERROR:
                return true;
            default:
                return false;
        }
    }
}
