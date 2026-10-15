package com.codeaudit.code_audit_backend.config;

import com.codeaudit.code_audit_backend.dto.ScaSettingsDTO;
import com.codeaudit.code_audit_backend.dto.ScaSettingsUpdateDTO;

/**
 * SCA 推荐默认配置（安全扫描平台最佳实践）。
 * <p>
 * 设计原则：默认开启组件漏洞检测；扫描链路只依赖本地漏洞库，避免外网波动影响任务；
 * 跳过 test 依赖与无版本组件以降低误报；SCA 失败不阻断 SAST；
 * 在已构建调用图时默认可达性标注以辅助排优先级。
 */
public final class ScaSettingsDefaults {

    /** 扫描流水线默认执行 SCA */
    public static final boolean SCAN_ENABLED = true;

    /** SCA 异常不导致整次扫描失败 */
    public static final boolean FAIL_SOFT = true;

    /** 覆盖典型单体依赖规模，同时容纳"拉取依赖"开启后的已安装组件清单（npm 项目常见上千） */
    public static final int MAX_PACKAGES = 2000;

    /** 递归解包 JAR/WAR/EAR 内嵌依赖的最大层数（含 BOOT-INF/lib、WEB-INF/lib 等） */
    public static final int JAR_UNPACK_MAX_DEPTH = 3;

    /** 生产 SCA 通常不纳入 test 依赖 */
    public static final boolean INCLUDE_TEST_SCOPE = false;

    /** 无可靠版本号时跳过匹配，减少误报 */
    public static final boolean REQUIRE_RESOLVED_VERSION = true;

    /** 结合调用图标注漏洞可达性（需 PARSE_CALLGRAPH 未跳过） */
    public static final boolean REACHABILITY_ENABLED = true;

    /** AI 审计队列同步为可选增强，默认关闭以免重复入库 */
    public static final boolean SYNC_TO_AI_QUEUE = false;

    /** 启用本地 OSV 漏洞情报库 */
    public static final boolean VULN_INTEL_ENABLED = true;

    /** 优先查本地库，速度快、可离线 */
    public static final boolean LOCAL_FIRST = true;

    /** 手工查询可显式开启在线回退；扫描链路保持本地库模式 */
    public static final boolean ONLINE_FALLBACK = false;

    /** 启用 Anchore Syft CLI 作为 SCA 补充（需服务器安装 syft） */
    public static final boolean SYFT_ENABLED = false;

    /** Syft 可执行文件路径或命令名 */
    public static final String SYFT_BINARY = "syft";

    /** Syft 扫描超时（秒） */
    public static final int SYFT_TIMEOUT_SECONDS = 180;

    /** 默认关闭 Nexus，需管理员显式配置 */
    public static final boolean NEXUS_ENABLED = false;

    public static final String NEXUS_VERSION = "AUTO";

    public static final String NEXUS_BASE_URL = "";

    public static final String NEXUS_REPOSITORY = "maven-public";

    public static final String NEXUS_USERNAME = "";

    public static final int NEXUS_TIMEOUT_SECONDS = 15;

    /** 依赖拉取用各生态 Nexus 代理仓库名（可选；默认空=不接管，走各生态默认源） */
    public static final String NEXUS_NPM_REPOSITORY = "";
    public static final String NEXUS_GO_REPOSITORY = "";
    public static final String NEXUS_COMPOSER_REPOSITORY = "";

    /** 供 {@code @Value} 默认值引用的编译期字符串常量 */
    public static final String STR_TRUE = "true";
    public static final String STR_FALSE = "false";

    private ScaSettingsDefaults() {
    }

    public static ScaSettingsDTO toDto() {
        ScaSettingsDTO dto = new ScaSettingsDTO();
        dto.setScanEnabled(SCAN_ENABLED);
        dto.setFailSoft(FAIL_SOFT);
        dto.setMaxPackages(MAX_PACKAGES);
        dto.setJarUnpackMaxDepth(JAR_UNPACK_MAX_DEPTH);
        dto.setIncludeTestScope(INCLUDE_TEST_SCOPE);
        dto.setRequireResolvedVersion(REQUIRE_RESOLVED_VERSION);
        dto.setReachabilityEnabled(REACHABILITY_ENABLED);
        dto.setSyncToAiQueue(SYNC_TO_AI_QUEUE);
        dto.setVulnIntelEnabled(VULN_INTEL_ENABLED);
        dto.setLocalFirst(LOCAL_FIRST);
        dto.setOnlineFallback(ONLINE_FALLBACK);
        dto.setSyftEnabled(SYFT_ENABLED);
        dto.setSyftBinary(SYFT_BINARY);
        dto.setSyftTimeoutSeconds(SYFT_TIMEOUT_SECONDS);
        dto.setNexusEnabled(NEXUS_ENABLED);
        dto.setNexusVersion(NEXUS_VERSION);
        dto.setNexusBaseUrl(NEXUS_BASE_URL);
        dto.setNexusRepository(NEXUS_REPOSITORY);
        dto.setNexusUsername(NEXUS_USERNAME);
        dto.setNexusPasswordConfigured(false);
        dto.setNexusTimeoutSeconds(NEXUS_TIMEOUT_SECONDS);
        dto.setNexusNpmRepository(NEXUS_NPM_REPOSITORY);
        dto.setNexusGoRepository(NEXUS_GO_REPOSITORY);
        dto.setNexusComposerRepository(NEXUS_COMPOSER_REPOSITORY);
        return dto;
    }

    public static ScaSettingsUpdateDTO toUpdateDto() {
        ScaSettingsUpdateDTO dto = new ScaSettingsUpdateDTO();
        dto.setScanEnabled(SCAN_ENABLED);
        dto.setFailSoft(FAIL_SOFT);
        dto.setMaxPackages(MAX_PACKAGES);
        dto.setJarUnpackMaxDepth(JAR_UNPACK_MAX_DEPTH);
        dto.setIncludeTestScope(INCLUDE_TEST_SCOPE);
        dto.setRequireResolvedVersion(REQUIRE_RESOLVED_VERSION);
        dto.setReachabilityEnabled(REACHABILITY_ENABLED);
        dto.setSyncToAiQueue(SYNC_TO_AI_QUEUE);
        dto.setVulnIntelEnabled(VULN_INTEL_ENABLED);
        dto.setLocalFirst(LOCAL_FIRST);
        dto.setOnlineFallback(ONLINE_FALLBACK);
        dto.setSyftEnabled(SYFT_ENABLED);
        dto.setSyftBinary(SYFT_BINARY);
        dto.setSyftTimeoutSeconds(SYFT_TIMEOUT_SECONDS);
        dto.setNexusEnabled(NEXUS_ENABLED);
        dto.setNexusVersion(NEXUS_VERSION);
        dto.setNexusBaseUrl(NEXUS_BASE_URL);
        dto.setNexusRepository(NEXUS_REPOSITORY);
        dto.setNexusUsername(NEXUS_USERNAME);
        dto.setNexusPassword("");
        dto.setNexusTimeoutSeconds(NEXUS_TIMEOUT_SECONDS);
        dto.setNexusNpmRepository(NEXUS_NPM_REPOSITORY);
        dto.setNexusGoRepository(NEXUS_GO_REPOSITORY);
        dto.setNexusComposerRepository(NEXUS_COMPOSER_REPOSITORY);
        return dto;
    }
}
