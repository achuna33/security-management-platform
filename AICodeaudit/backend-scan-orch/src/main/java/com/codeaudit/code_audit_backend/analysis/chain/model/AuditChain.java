package com.codeaudit.code_audit_backend.analysis.chain.model;

import com.fasterxml.jackson.annotation.JsonInclude;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.List;

/**
 * 审计链（S1 核心模型）：入口到 sink 的有序调用路径 + 身份（chainId）+ 等价类键 + 覆盖标注。
 * <p>
 * 不变量（INV-7 的实现载体）：
 * <ul>
 *   <li>chainId = hash(sinkRef + 归一化边序列)，行号不进身份；</li>
 *   <li>同一条链无论来自 SAST 节点序列、图枚举还是 LLM 结构化输出，归一化后 chainId 相同；</li>
 *   <li>环折叠只记 {@link BackEdgeRecord}，不改身份。</li>
 * </ul>
 * TODO-153/PR-A（terminal 口径）：chainId 的 sinkRef 一律取「链末节点的规范化键」
 * （{@code terminalKey}），不取 finding 的 file+method——见 {@code ChainIdentity}。
 */
@Data
@Builder(toBuilder = true)
@NoArgsConstructor
@AllArgsConstructor
public class AuditChain {

    /** SHA-256 十六进制（64 位长），由 ChainNormalizer 生成，跨来源稳定。 */
    private String chainId;

    /** 关联漏洞 id（TODO-095 项目黑板总览消费；不参与链身份）。 */
    private Long vulnerabilityId;

    private MethodRef sink;

    private String ruleKey;

    private String ruleVersion;

    /** 入口→sink 有序边序列（已归一化：自环剔除、环折叠）。 */
    private List<AuditChainEdge> edges;

    private EntryPoint entry;

    /** 等价类键 = hash(入口族 + sanitizer 集 + sinkRef)，S5 折叠判定用。 */
    private String eqClassKey;

    private CoverageNote coverage;

    private ChainSource source;

    /** 环折叠留痕（诊断用，不进身份）。 */
    private List<BackEdgeRecord> backEdges;

    /**
     * 链末节点规范键（terminal 口径的 sinkRef）。单节点链必需（无末边可推导），
     * 多节点链可由末边 to 推导；持久化到 {@code audit_chain.terminal_key} 用于还原。
     * 缺失时 {@code ChainIdentity} 回退旧算法（finding sink）并告警，不抛异常。
     */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    private String terminalKey;
}
