package com.codeaudit.code_audit_backend.analysis.chain.model;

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
 */
@Data
@Builder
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
}
