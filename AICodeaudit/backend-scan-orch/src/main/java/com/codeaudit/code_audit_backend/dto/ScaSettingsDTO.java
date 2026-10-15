package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

/**
 * SCA（组件漏洞扫描）系统设置。
 */
@Data
public class ScaSettingsDTO {

    /** 扫描流水线中启用组件漏洞扫描 */
    private boolean scanEnabled;

    /** 组件扫描失败时不中断整次任务 */
    private boolean failSoft;

    /** 单次扫描最多识别的组件数量 */
    private int maxPackages;

    /** JAR/WAR/EAR 内嵌依赖递归解包最大层数 */
    private int jarUnpackMaxDepth;

    /** 是否包含 test scope 依赖 */
    private boolean includeTestScope;

    /** 无可靠版本号的组件是否跳过 CVE 匹配 */
    private boolean requireResolvedVersion;

    /** 结合调用图标注组件漏洞可达性 */
    private boolean reachabilityEnabled;

    /** 将 SCA 漏洞同步到 AI 审计队列 */
    private boolean syncToAiQueue;

    /** 启用本地漏洞情报库 */
    private boolean vulnIntelEnabled;

    /** 优先查询本地 OSV 库 */
    private boolean localFirst;

    /** 本地未命中时回退在线 OSV */
    private boolean onlineFallback;

    /** 启用 Syft CLI 补充扫描 */
    private boolean syftEnabled;

    /** Syft 可执行文件 */
    private String syftBinary;

    /** Syft 超时秒数 */
    private int syftTimeoutSeconds;

    /** 启用 Nexus 私服补全 POM/BOM */
    private boolean nexusEnabled;

    /** AUTO / NEXUS2 / NEXUS3 */
    private String nexusVersion;

    /** Nexus Base URL，如 http://nexus.example.com:8081 */
    private String nexusBaseUrl;

    /** Maven2 仓库名，如 maven-public */
    private String nexusRepository;

    private String nexusUsername;

    /** 是否已配置密码（不回显明文） */
    private boolean nexusPasswordConfigured;

    private int nexusTimeoutSeconds;

    /** 依赖拉取：npm 代理仓库名（可选，空=不接管） */
    private String nexusNpmRepository;

    /** 依赖拉取：Go 代理仓库名（可选，空=不接管） */
    private String nexusGoRepository;

    /** 依赖拉取：Composer 代理仓库名（可选，空=不接管） */
    private String nexusComposerRepository;

    /** 漏洞库状态（只读，供设置页展示） */
    private VulnIntelStatusDTO intelStatus;
}
