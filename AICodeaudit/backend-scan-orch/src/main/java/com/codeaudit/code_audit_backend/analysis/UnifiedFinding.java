package com.codeaudit.code_audit_backend.analysis;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.List;

@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class UnifiedFinding {
    private String findingKey;
    private Long projectId;
    private Long auditTaskId;
    private Long vulnerabilityId;
    private String engine;
    private String engineVersion;
    private String algorithmVersion;
    private String ruleCode;
    private String ruleVersion;
    private String title;
    private String description;
    private String recommendation;
    private String rulePattern;
    private String type;
    private String severity;
    private String file;
    private Integer line;
    private String methodName;
    private FindingVerdict proofStatus;
    private Double confidenceScore;
    private String degradationReason;
    private List<EvidenceStep> evidence;
    /** AI 或规则引擎提供的 HTTP 复现请求包；随 finding evidence 一并持久化。 */
    @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_EMPTY)
    private List<java.util.Map<String, Object>> httpRequests;
    /** True when untrusted HTTP examples were dropped or bounded by the safety policy. */
    @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_DEFAULT)
    private boolean httpRequestsTruncated;
    /** 可信度评分分解（base/ratio/confirmed 等因子），随证据 JSON 落库；非污点路径为 null。 */
    private java.util.Map<String, Object> scoreBreakdown;
    /** 逐链污点轨迹快照（同一 sink 多条路径时逐条记录；有界，最多 10 条），随证据 JSON 落库。 */
    @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
    private java.util.List<java.util.Map<String, Object>> chains;
    /** 链上 Sanitizer 函数名（SANITIZED=生效名单；其余 verdict=已遇到但未覆盖该 Sink 档），随证据 JSON 落库；PHP worker 产出。 */
    @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
    private List<String> sanitizers;
    /** 从路由/控制器/任务入口到 finding sink 的结构可达性证据，随 evidence envelope 落库。 */
    @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
    private List<java.util.Map<String, Object>> entryReach;
    /** Worker 入口链被 8 条帽或深度帽截断时为 true，映射到 mapperCallerGraph.truncated。 */
    @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
    private Boolean entryReachTruncated;
    /**
     * 入口巡检控制存在性论证（PR-H1/呈现设计 §三）：三元组 + 层级证据 + 缺陷构成 +
     * 证据引用的结构化 JSON，随 evidence envelope 落库——此前这些字段过门即丢、
     * 折叠进 description 文本，前端论证卡无从分层展示。仅 AI_PATROL 引擎产出。
     */
    @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
    private java.util.Map<String, Object> patrolEvidence;
    /**
     * TODO-194：私有方法可达性证明（四事实结构化 JSON：kind/method/declaredIn/modifiers/
     * inClassCallSites/inClassInEdges/crossClassInEdges/reflectionInEdges），随 evidence
     * envelope 落库。存在即表示该 finding 的 NOT_REACHABLE 为证明性终局（coverage.complete=true），
     * AI 审计读侧据此把 evidenceComplete 置真、守门放行否定结论。
     */
    @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
    private java.util.Map<String, Object> reachabilityProof;
}
