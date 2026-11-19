package com.codeaudit.code_audit_backend.model;

import lombok.Data;
import javax.persistence.*;
import java.time.LocalDateTime;

@Data
@Entity
@Table(name = "project_configs")
public class ProjectConfig {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id; // 项目配置ID

    @Column(name = "project_id", nullable = false, unique = true)
    private Long projectId; // 项目ID

    @Column(name = "project_name", nullable = false)
    private String projectName; // 项目名称

    @Column(name = "system_id", nullable = false)
    private Long systemId; // 系统ID

    @Column(nullable = false)
    private String version; // 项目版本

    @Column(nullable = false)
    private String language; // 项目语言

    @Column(nullable = false)
    private String engine; // 使用的引擎

    @Column(name = "security_level", nullable = false)
    private Integer securityLevel; // 安全级别

    @Column(name = "send_email", nullable = false)
    private String sendEmail; // 发送邮件

    @Column(name = "detection_method", nullable = false)
    private String detectionMethod; // 检测方法

    @Column(name = "git_config_id")
    private Long gitConfigId; // Git配置ID

    @Column(name = "file_uuid")
    private String fileUuid; // 文件UUID

    /** 上次成功构建 Neo4j 调用图时对应的版本化语义指纹：cg:v2 + 制品摘要 + profile。 */
    @Column(name = "call_graph_content_sha256", length = 96)
    private String callGraphContentSha256;

    /** 调用图语义配置与完整解析统计；缺失时缓存不得命中。 */
    @Column(name = "call_graph_cache_metadata_json", columnDefinition = "TEXT")
    private String callGraphCacheMetadataJson;

    /** 最近一次调用图构建状态：running | success | partial | failed。 */
    @Column(name = "call_graph_build_status", length = 16)
    private String callGraphBuildStatus;

    /** 最近一次全量调用图构建 ID。 */
    @Column(name = "call_graph_build_id", length = 128)
    private String callGraphBuildId;

    @Column(name = "call_graph_build_started_at")
    private LocalDateTime callGraphBuildStartedAt;

    @Column(name = "call_graph_build_finished_at")
    private LocalDateTime callGraphBuildFinishedAt;

    @Column(name = "call_graph_build_error", columnDefinition = "TEXT")
    private String callGraphBuildError;

    /** 项目默认扫描模式：full | incremental */
    @Column(name = "default_scan_mode", length = 16)
    private String defaultScanMode;

    /** 是否已完成至少一次成功扫描（首次扫描强制全量） */
    @Column(name = "first_scan_completed", nullable = false)
    private Boolean firstScanCompleted = false;

    /** 旧兼容字段；依赖代码是否参与分析由 scanComponentVulnerabilities 统一控制。 */
    @Column(name = "scan_dependencies", nullable = false)
    private Boolean scanDependencies = false;

    /** 源码工程跳转定义时是否允许搜索项目内 SDK/JAR 包；默认开启。 */
    @Column(name = "sdk_source_search_enabled", nullable = false)
    private Boolean sdkSourceSearchEnabled = true;

    /** Git 拉取项目保存时是否强制重新拉取并打包源码。 */
    @Column(name = "force_git_refresh", nullable = false)
    private Boolean forceGitRefresh = true;

    /** 是否扫描组件漏洞；默认关闭，避免 SCA 影响纯 SAST 扫描流程。 */
    @Column(name = "scan_component_vulnerabilities", nullable = false)
    private Boolean scanComponentVulnerabilities = false;

    /**
     * Git 拉取/上传打包时是否下载依赖（Maven→target/dependency、npm→node_modules、Go/PHP→vendor）。
     * 依赖源优先平台设置的 Nexus（各生态代理仓库名），未配置回退服务端配置，再回退官方源。
     * columnDefinition 带 DEFAULT 0：ddl-auto=update 加列时存量行保持关闭。
     */
    @Column(name = "fetch_dependencies", nullable = false, columnDefinition = "TINYINT(1) NOT NULL DEFAULT 0")
    private Boolean fetchDependencies = false;

    /**
     * 是否将 SAST 与 AI 能力用于依赖代码（与组件漏洞扫描相互独立）：依赖代码进 Neo4j 调用图、
     * SAST 检测与 AI 审计。默认关闭——第三方代码问题通常以升级组件方式修复（见 SCA），
     * SAST/AI 分析成本高且可达性精度受影响；组件忽略名单按组件粒度再排除。
     * columnDefinition 带 DEFAULT 0：ddl-auto=update 加列时存量行保持关闭。
     */
    @Column(name = "analyze_dependency_code", nullable = false, columnDefinition = "TINYINT(1) NOT NULL DEFAULT 0")
    private Boolean analyzeDependencyCode = false;

    /**
     * 依赖代码扫描模式（analyzeDependencyCode 开启时生效）：
     * ALL=不在忽略名单里的全扫（默认）；CUSTOM=只扫描匹配 dependencyCustomPatterns 白名单规则的依赖条目。
     * columnDefinition 带 DEFAULT：ddl-auto=update 加列时存量行保持 ALL。
     */
    @Column(name = "dep_scan_mode", nullable = false, length = 16, columnDefinition = "VARCHAR(16) NOT NULL DEFAULT 'ALL'")
    private String dependencyScanMode = "ALL";

    /** CUSTOM 模式白名单规则：每行一条，{@code *} 为任意字符序列通配（如 *demo*）；匹配制品条目完整路径。 */
    @Column(name = "dep_custom_patterns", columnDefinition = "TEXT")
    private String dependencyCustomPatterns;

    /**
     * 尽力拉取的依赖失败明细（JSON 数组，见 DependencyFetchFailureDTO）；null/空=全部成功。
     * 配置页以气泡展示；保存时由服务端根据拉取结果写入，不接受请求覆写。
     */
    @Column(name = "dep_fetch_failures", columnDefinition = "TEXT")
    private String depFetchFailures;

    /**
     * AI 审计污点可信度准入阈值：可信度 ≥ 阈值的漏洞进入 AI 审计（手动勾选与 SCA 组件漏洞不受限）。
     * 默认 0.5 = 确认为 Web 入口的基准可信度；无可信度数据（未跑污点/历史存量）按 0.5 参与判定。
     * 取代原 include_unhit_findings_in_ai_audit 布尔开关（hit 旁路机制已由置信度机制取代）。
     */
    @Column(name = "ai_audit_confidence_threshold", nullable = false)
    private Double aiAuditConfidenceThreshold = 0.5D;

    /**
     * AI 审计总开关：LLM 作为 SAST 之后的增强判定层。
     * 关闭时 SAST 扫描结论直接进入台账，单条/批量审计入口统一拒绝；默认开启保持存量行为。
     * columnDefinition 带 DEFAULT 1：ddl-auto=update 对已有表加列时存量行回填为开启，
     * 避免 MySQL 无默认 NOT NULL 列被隐式填 0 把存量项目静默关闭。
     */
    @Column(name = "ai_audit_enabled", nullable = false, columnDefinition = "TINYINT(1) NOT NULL DEFAULT 1")
    private Boolean aiAuditEnabled = true;

    /**
     * 入口巡检轨道开关（TODO-191）：Agent 以入口清单为单元自主发现权限/越权/逻辑类漏洞。
     * 三态语义（与 EntryPatrolAutoListener.patrolEnabledFor 对齐）：NULL 继承
     * {@link #aiAuditEnabled}——开了 AI 审计的项目默认获得巡检（产品决策：默认自动开，
     * 前端从未暴露该开关，NULL 即系统默认）；显式 TRUE/FALSE 受尊重，关闭走显式 FALSE。
     * V5 迁移已把列改为 NULL DEFAULT NULL 并将存量 0 值（均为系统默认）归位 NULL。
     */
    @Column(name = "ai_audit_entry_patrol_enabled")
    private Boolean aiAuditEntryPatrolEnabled;

    @Column(name = "ai_audit_contract_mode", length = 24, columnDefinition = "VARCHAR(24) DEFAULT 'LEGACY'")
    private String aiAuditContractMode = "LEGACY";

    @Column(name = "ai_audit_shadow_token_budget", columnDefinition = "BIGINT DEFAULT 0")
    private Long aiAuditShadowTokenBudget = 0L;

    /**
     * 项目级 AI 审计模型覆盖：仅覆盖模型名，凭据/端点沿用系统用途绑定的条目。
     * null/空 = 跟随系统配置（设置→模型与密钥 的 AUDIT_LLM 绑定）。
     * 模型须能被该条目网关提供服务，无效模型名在调用时快速失败。
     */
    @Column(name = "ai_audit_model", length = 128)
    private String aiAuditModel;

    /** 项目级 RAG 生成模型覆盖；null/空 = 跟随系统 RAG_LLM 绑定。 */
    @Column(name = "ai_rag_model", length = 128)
    private String aiRagModel;

    /** 项目级嵌入模型覆盖；null/空 = 跟随系统 RAG_EMBEDDING 绑定。变更后需重建知识库索引。 */
    @Column(name = "ai_embedding_model", length = 128)
    private String aiEmbeddingModel;

    /**
     * AI 审计高级范围过滤——漏洞类型白名单（CSV，权威类型码）。与危害等级白名单为
     * 并集关系：命中任一所选类型 或 任一所选等级 的候选进入 AI 审核。
     * null/空 = 该维度不参与（默认，全部进入现有 AI 审核流程）；仅约束批量/自动派发，手动勾选不受限。
     */
    @Column(name = "ai_audit_filter_vuln_types", columnDefinition = "TEXT")
    private String aiAuditFilterVulnTypes;

    /**
     * AI 审计高级范围过滤——危害等级白名单（CSV，取值 CRITICAL/HIGH/MEDIUM/LOW）。
     * 与漏洞类型白名单为并集关系。null/空 = 该维度不参与。
     */
    @Column(name = "ai_audit_filter_severities", length = 64)
    private String aiAuditFilterSeverities;

    /**
     * AI 审计高级范围过滤——Web 输入源模式：null/空 = 不过滤；
     * ONLY_WEB=仅审计有 Web 输入源的候选；EXCLUDE_WEB=仅审计无 Web 输入源的候选。
     */
    @Column(name = "ai_audit_filter_web_source", length = 16)
    private String aiAuditFilterWebSource;

    /** 是否在基础扫描完成后启用 Security Agent 子任务。 */
    @Column(name = "security_agent_enabled", nullable = false)
    private Boolean securityAgentEnabled = false;

    /** 是否在扫描完成后自动派发 Security Agent。 */
    @Column(name = "security_agent_auto_run", nullable = false)
    private Boolean securityAgentAutoRun = true;

    /** AUTHZ,CONFIG,CRYPTO_PRIVACY */
    @Column(name = "security_agent_modules", length = 128, nullable = false)
    private String securityAgentModules = "CONFIG";

    /** STATIC_ONLY | STATIC_AI | VERIFY */
    @Column(name = "security_agent_run_mode", length = 32, nullable = false)
    private String securityAgentRunMode = "STATIC_ONLY";

    /** 低于该可信度的候选不进入项目漏洞台账。 */
    @Column(name = "security_agent_confidence_threshold", nullable = false)
    private Double securityAgentConfidenceThreshold = 0.75D;

    /** 是否沿用现有漏洞运营同步链路。 */
    @Column(name = "security_agent_sync_to_vuln_ops", nullable = false)
    private Boolean securityAgentSyncToVulnOps = true;

    /** 项目级解压黑名单，按行/逗号分隔；与全局 Unzip_file_blackList 合并。 */
    @Column(name = "unzip_file_blacklist", columnDefinition = "TEXT")
    private String unzipFileBlacklist;

    @Column(name = "create_time", nullable = false, updatable = false)
    private LocalDateTime createTime = LocalDateTime.now(); // 创建时间

    @Column(name = "update_time", nullable = false)
    private LocalDateTime updateTime = LocalDateTime.now(); // 更新时间

    @PreUpdate
    protected void onUpdate() {
        updateTime = LocalDateTime.now();
    }
}
