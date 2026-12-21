package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

import java.time.LocalDate;
import java.time.LocalDateTime;

@Data
public class ProjectFindingDTO {
    private Long id;
    private Long projectId;
    private String kind;
    private String fingerprint;
    private String status;
    private String resolutionType;
    private String severity;
    private String title;
    private Long assigneeUserId;
    private LocalDate dueDate;
    private String remark;
    private String aiAuditResult;
    private String aiAuditConclusion;
    private String aiSuggestedStatus;
    private Long firstSeenTaskId;
    private LocalDateTime firstSeenAt;
    private Long lastSeenTaskId;
    private LocalDateTime lastSeenAt;
    private String lastSeenEngine;
    private String lastSeenBranch;
    /** 最近一次出现的落点（取自 lastSeenLocation JSON）：SAST 行有值，SCA 行与巡检行为 null */
    private String lastSeenFile;
    private String lastSeenLine;
    private String lastSeenMethod;
    private Long lastAbsentTaskId;
    private LocalDateTime lastAbsentAt;
    private Integer absentCount;
    private LocalDateTime fixedCandidateAt;
    private LocalDateTime verifiedFixedAt;
    /** 最近一次缺席的证据等级 code（TODO-235）：FILE_DELETED / FILE_MODIFIED / FILE_UNCHANGED / PACKAGE_* / UNKNOWN */
    private String absenceEvidenceCode;
    /** 证据等级的展示文案 */
    private String absenceEvidenceLabel;
    /** 人工驳回「疑似已修复」的时间与操作人：之后只有证据升级才会再次提醒 */
    private LocalDateTime absenceDismissedAt;
    private String absenceDismissedBy;
    private Integer occurrenceCount;
    private Integer regressionCount;
    private String diffStatus;
    private Long snapshotId;
    /** 统一漏洞编号 AVUL-SAST-xxxxxxxx */
    private String vulnNo;
    private String vulnOpsSyncStatus;
    private LocalDateTime vulnOpsLastSyncAt;
    private String vulnOpsLastSyncError;
    /**
     * 是否「需 LLM 鉴别的 SAST 候选」（控制缺失型，SAST 行级检测器产出）——台账实体不存漏洞类型，
     * 由接口层按当页 findingId 回查漏洞类型后补记；未补记时为 null（前端按否处理）。
     */
    private Boolean requiresLlmScreening;

    /* ───────── 实体列透出（TODO-238 结果体验重做：详情页就地处置需要的状态元数据） ───────── */

    /** 复核分桶码（实体列 review_reason_code）：如 MODEL_UNCERTAIN_NOT_TERMINAL;SUPPLEMENT_UNRESOLVED[x]；终局结论为 null */
    private String reviewReasonCode;
    /** 最近一次人工处置状态变更的时间与操作人（实体列） */
    private LocalDateTime lastStatusChangedAt;
    private String lastStatusChangedBy;
    /** 处置到期时间：仅 risk_accepted / ignored 下有值；到期后由定时任务重开（其余状态恒为 null） */
    private LocalDateTime statusExpiresAt;

    /* ───────── 代表快照行派生字段（列表接口按当页 findingId 批量回查；取不到为 null，不伪造默认值） ───────── */

    /** 漏洞类型码（取自代表快照行 type；代表行 = 最新任务 auditTask.id 最大的一行） */
    private String vulnType;
    /** 引擎判定原值（代表快照行 proof_status：PROVEN/CANDIDATE/SANITIZED/NOT_REACHABLE/INCONCLUSIVE；无证据为 null） */
    private String engineVerdict;
    /** 引擎置信度（代表快照行 confidence_score；无证据为 null） */
    private Double confidenceScore;
    /** 污点路径总数 / 完全传播路径数（代表快照行最新 finding_evidence.scoreBreakdown；无证据为 null，前端按单路径展示） */
    private Integer pathTotal;
    private Integer pathCompleted;
    /** Web 输入源标记：WEB / OTHER_SOURCE / UNKNOWN / NOT_APPLICABLE（与 /api/defects 行同算法；无证据为 null） */
    private String inputSourceMark;
    /** AI 结论所基于的扫描任务：aiAuditResult JSON 里 pathResults[].auditTaskId 的最大值；解析不出为 null */
    private Long aiAuditedTaskId;
    /**
     * AI 结论是否可能过期（后端算好，前端不自己推断）：结论基于的任务早于最近一次报出的任务，且两个任务不是同一个代码包
     * （artifactSha256 相同说明代码没变，不算过期；任一侧取不到包哈希时只按任务号判断）。任一侧任务号未知为 null。
     */
    private Boolean conclusionStale;
    /** 负责人用户名（按 assigneeUserId 批量解析；用户不存在或未指派为 null） */
    private String assigneeName;
    /** 同一台账下的快照行数（chainCount；无快照行为 null） */
    private Integer chainCount;

    /* ───────── 复测闭环与跨项目范围（TODO-240 结果体验 v2）───────── */

    /** 最近一次「发起复测」的时间（取处置流水 action=retest_request 的最大时间；没发起过为 null） */
    private LocalDateTime retestRequestedAt;
    /** 已确认、发起过复测，且之后还没有完成的正式扫描（后端算好，前端不自己推断） */
    private Boolean retestPending;
    /**
     * 本项目能否通报到漏洞运营：跨项目台账逐行下发（各项目不同）；
     * 单项目接口放响应层（FindingListResponse.notifyApplicable），行级为 null。
     */
    private Boolean notifyApplicable;
    /** 项目 AI 审计总开关：跨项目台账逐行下发；单项目接口放响应层，行级为 null。 */
    private Boolean aiAuditEnabled;
    /** 跨项目范围才有：所属项目名称；单项目接口不填（前端已有项目上下文）。 */
    private String projectName;
    /** 跨项目范围才有：所属系统名称。 */
    private String systemName;
}
