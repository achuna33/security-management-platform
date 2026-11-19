package com.codeaudit.code_audit_backend.dto;

import lombok.Data;
import java.time.LocalDateTime;

@Data
public class ProjectConfigDTO {
    private Long id;
    private Long projectId;
    private String projectName;
    private Long systemId;
    private String version;
    private String language;
    private String engine;
    private Integer securityLevel;
    private String sendEmail;
    private String detectionMethod;
    private Long gitConfigId;
    private String gitUrl;
    private String gitBranch;
    private Long credentialId;
    private String fileUuid;
    private LocalDateTime createTime;
    private LocalDateTime updateTime;

    /** full | incremental */
    private String defaultScanMode;

    private Boolean firstScanCompleted;

    private Boolean scanDependencies;

    private Boolean sdkSourceSearchEnabled;

    /** Git 拉取项目保存时是否强制重新拉取并打包源码。 */
    private Boolean forceGitRefresh;

    private Boolean scanComponentVulnerabilities;

    /** Git 拉取/上传打包时是否下载依赖（Maven/npm/Go/PHP 自动识别清单）。 */
    private Boolean fetchDependencies;

    /** SAST 与 AI 分析依赖代码（与组件漏洞扫描相互独立；默认关闭）。 */
    private Boolean analyzeDependencyCode;

    /** 依赖代码扫描模式：ALL=不在忽略名单里的全扫（默认）；CUSTOM=只扫白名单规则匹配项。 */
    private String dependencyScanMode;

    /** CUSTOM 模式白名单规则（每行一条，* 为通配，如 *demo*）。 */
    private String dependencyCustomPatterns;

    /** 尽力拉取的依赖失败明细（JSON 数组字符串，见 DependencyFetchFailureDTO）；空=全部成功。仅回传，不接受请求覆写。 */
    private String depFetchFailures;

    /** 仅回传不落库：保存未阻断但源码包同步失败（如依赖工具链缺失）时的告警，前端 toast 展示。 */
    private String sourceSyncWarning;

    /** AI 审计污点可信度准入阈值（默认 0.5 = Web 入口基准可信度） */
    private Double aiAuditConfidenceThreshold;

    /** AI 审计总开关：LLM 增强判定层；关闭时 SAST 结论直接入台账（null 视为开启） */
    private Boolean aiAuditEnabled;
    /** 入口巡检轨道开关（TODO-191，缺省视为关闭）。 */
    private Boolean aiAuditEntryPatrolEnabled;

    private String aiAuditContractMode;
    private Long aiAuditShadowTokenBudget;

    /** 项目级 AI 审计模型覆盖；null/空 = 跟随系统 AUDIT_LLM 绑定 */
    private String aiAuditModel;

    /** 项目级 RAG 生成模型覆盖；null/空 = 跟随系统 RAG_LLM 绑定 */
    private String aiRagModel;

    /** 项目级嵌入模型覆盖；null/空 = 跟随系统 RAG_EMBEDDING 绑定 */
    private String aiEmbeddingModel;

    /**
     * AI 审计高级范围过滤——漏洞类型白名单（CSV 权威类型码）；与危害等级白名单并集。
     * 请求侧：null = 未携带不重置；空串 = 显式清除（该维度不参与）。
     */
    private String aiAuditFilterVulnTypes;

    /**
     * AI 审计高级范围过滤——危害等级白名单（CSV：CRITICAL/HIGH/MEDIUM/LOW）；与漏洞类型白名单并集。
     * 请求侧：null = 未携带不重置；空串 = 显式清除（该维度不参与）。
     */
    private String aiAuditFilterSeverities;

    /**
     * AI 审计高级范围过滤——Web 输入源模式：null/空 = 不过滤；
     * ONLY_WEB=仅审计有 Web 输入源；EXCLUDE_WEB=仅审计无 Web 输入源。
     */
    private String aiAuditFilterWebSource;

    private Boolean securityAgentEnabled;

    private Boolean securityAgentAutoRun;

    private String securityAgentModules;

    private String securityAgentRunMode;

    private Double securityAgentConfidenceThreshold;

    private Boolean securityAgentSyncToVulnOps;

    private String unzipFileBlacklist;
}
