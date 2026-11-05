package com.codeaudit.code_audit_backend.model;

import lombok.Data;

import javax.persistence.Column;
import javax.persistence.Entity;
import javax.persistence.GeneratedValue;
import javax.persistence.GenerationType;
import javax.persistence.Id;
import javax.persistence.Index;
import javax.persistence.Table;
import java.time.LocalDateTime;

/**
 * 入口巡检逐入口结果行（呈现设计 §7.4，PR-H1）——每个巡检过的入口一行，
 * verdict 覆盖 confirmed/rejected/review/skipped/failed 全部结论：
 * safe（rejected=不是漏洞）与复核不是 finding（防误报洪泛不落漏洞表），
 * 但覆盖漏斗与 safe 对照组必须可查，故独立于 vulnerabilities 落库。
 *
 * <p>结构化论证字段（三元组/layers/缺陷构成/证据引用）随行存储，
 * 供「控制论证卡」与跨页反查直读，不再折叠进 description 文本。</p>
 */
@Data
@Entity
@Table(name = "entry_patrol_results", indexes = {
        @Index(name = "idx_patrol_result_job", columnList = "job_id"),
        @Index(name = "idx_patrol_result_proj", columnList = "project_id, logical_id")})
public class EntryPatrolResult {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "job_id", nullable = false)
    private Long jobId;

    @Column(name = "project_id", nullable = false)
    private Long projectId;

    /** filePath#method#line，与 entry_inventory 逻辑键对齐。 */
    @Column(name = "logical_id", length = 512, nullable = false)
    private String logicalId;

    @Column(name = "file_path", length = 512)
    private String filePath;

    @Column(name = "class_name", length = 256)
    private String className;

    @Column(name = "method_name", length = 256)
    private String methodName;

    @Column(name = "line_number")
    private Integer lineNumber;

    @Column(name = "route", length = 512)
    private String route;

    @Column(name = "http_method", length = 16)
    private String httpMethod;

    @Column(name = "framework", length = 64)
    private String framework;

    @Column(name = "entry_kind", length = 64)
    private String entryKind;

    /** 入口画像（排序信号）：四布尔。 */
    @Column(name = "takes_external_id")
    private Boolean takesExternalId;

    @Column(name = "takes_role_param")
    private Boolean takesRoleParam;

    @Column(name = "write_operation")
    private Boolean writeOperation;

    @Column(name = "admin_flavored")
    private Boolean adminFlavored;

    @Column(name = "priority_score")
    private Integer priorityScore;

    /** confirmed / rejected(=safe) / review / skipped / failed。 */
    @Column(name = "verdict", length = 24, nullable = false)
    private String verdict;

    @Column(name = "category", length = 64)
    private String category;

    /** 合成规则码（与 persistFinding 落漏洞表 slink 同构：entry-patrol-<category 小写>）；null=failed/skipped 行。 */
    @Column(name = "rule_code", length = 96)
    private String ruleCode;

    @Column(name = "severity", length = 16)
    private String severity;

    @Column(name = "detail", columnDefinition = "TEXT")
    private String detail;

    // ── 控制存在性论证三元组 + 层级证据（结构化，论证卡直读） ──
    @Column(name = "authz_present", length = 8)
    private String authzPresent;

    @Column(name = "layers_json", length = 1024)
    private String layersJson;

    @Column(name = "authz_detail", columnDefinition = "TEXT")
    private String authzDetail;

    @Column(name = "ownership_binding", length = 512)
    private String ownershipBinding;

    @Column(name = "client_trust", length = 512)
    private String clientTrust;

    /** 控制有效性（四元组扩展）：控制存在但可伪造/空转=否——控制本体缺陷确认通道的信号面。 */
    @Column(name = "control_effective", length = 8)
    private String controlEffective;

    @Column(name = "risk_evidence", columnDefinition = "MEDIUMTEXT")
    private String riskEvidence;

    @Column(name = "fix_suggestions", columnDefinition = "MEDIUMTEXT")
    private String fixSuggestions;

    /** §9.2 缺陷构成 defect_components[] JSON。 */
    @Column(name = "components_json", columnDefinition = "TEXT")
    private String componentsJson;

    /** §9.2 证据引用 evidence_refs[] JSON。 */
    @Column(name = "evidence_refs_json", columnDefinition = "TEXT")
    private String evidenceRefsJson;

    /** confirmed/review 行回链 vulnerabilities（safe/skipped/failed 为空）。 */
    @Column(name = "vulnerability_id")
    private Long vulnerabilityId;

    @Column(name = "tokens")
    private Long tokens;

    @Column(name = "duration_ms")
    private Long durationMs;

    // ── 两段式深审（鉴权 fail-open 专项）第二段结论：confirmed/review 权限类行
    //    的定向根因级复核，verdict=BYPASS_CONFIRMED|NOT_BYPASSABLE|NEEDS_REVIEW ──

    /** BYPASS_CONFIRMED / NOT_BYPASSABLE / NEEDS_REVIEW；空=未深审。 */
    @Column(name = "deep_verdict", length = 24)
    private String deepVerdict;

    /** 深审全量结论 JSON（root_cause/trigger_params/bypass_path/poc_request/evidence_refs/fix_suggestions）。 */
    @Column(name = "deep_result_json", columnDefinition = "MEDIUMTEXT")
    private String deepResultJson;

    /** 深审确认且原先无 vulnerabilityId（review 行）时新建漏洞的回链。 */
    @Column(name = "deep_vulnerability_id")
    private Long deepVulnerabilityId;

    @Column(name = "deep_audited_at")
    private LocalDateTime deepAuditedAt;

    @Column(name = "created_at")
    private LocalDateTime createdAt;

    @javax.persistence.PrePersist
    public void prePersist() {
        if (createdAt == null) {
            createdAt = LocalDateTime.now();
        }
    }
}
