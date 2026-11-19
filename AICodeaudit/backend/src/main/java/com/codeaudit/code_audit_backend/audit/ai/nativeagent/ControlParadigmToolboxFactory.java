package com.codeaudit.code_audit_backend.audit.ai.nativeagent;

import com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentToolbox;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.tools.ArchiveSearchTools;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.tools.SecurityConfigPatternLibrary;

/**
 * TODO-212/PR-A（TODO-213）：主轨道控制范式工具箱派生工厂。
 *
 * <p>缺口背景：分类型决策树（VulnerabilityDecisionTrees 通用原则）要求跨文件上下文
 * 「用 search_security_config 获取」，但主轨道共享工具箱（AuditAgentToolboxConfig）只有
 * 补码与图工具——指令指向不存在的工具。本工厂按「控制范式缺陷 + 开关开 + 归档会话在场」
 * 三条件，从共享工具箱派生 scoped 视图并挂载检索工具（一份实现双宿主：巡检轨道同一
 * ArchiveSearchTools）。</p>
 *
 * <p>隔离纪律：scopedView 复制工具注册表，派生视图上 register 不回写共享 Bean——
 * 污点类缺陷与非审计场景的工具面零变化；工具闭包捕获 per-run 归档会话，随会话失效。
 * PR-B（TODO-214）起模式库经参数注入（双层：内置 + 项目级增量文件）。</p>
 */
public final class ControlParadigmToolboxFactory {

    public static final String TOOL_SEARCH_SECURITY_CONFIG = "search_security_config";
    public static final String TOOL_READ_SOURCE_FILE = "read_source_file";
    /** TODO-222：秘密范式检索工具（通用正则检索——常量用途追踪/配置覆盖核查）。 */
    public static final String TOOL_GREP_SOURCE = "grep_source";

    private ControlParadigmToolboxFactory() {
    }

    /** 兼容重载：内置默认模式库（等价 PR-A 行为）。 */
    public static AgentToolbox derive(AgentToolbox baseToolbox, NativeAgentAuditContext ctx, boolean enabled) {
        return derive(baseToolbox, ctx, enabled, null, false, false);
    }

    /** 兼容重载：内置默认模式库，秘密范式开关关（TODO-222 前行为）。 */
    public static AgentToolbox derive(AgentToolbox baseToolbox, NativeAgentAuditContext ctx, boolean enabled,
                                      SecurityConfigPatternLibrary library) {
        return derive(baseToolbox, ctx, enabled, library, false, false);
    }

    /** 兼容重载：通用归档读开关关（TODO-224 前行为）。 */
    public static AgentToolbox derive(AgentToolbox baseToolbox, NativeAgentAuditContext ctx, boolean enabled,
                                      SecurityConfigPatternLibrary library, boolean secretToolsEnabled) {
        return derive(baseToolbox, ctx, enabled, library, secretToolsEnabled, false);
    }

    /**
     * 派生生效工具箱：按范式路由命中分支挂载检索工具的 scoped 视图，否则原样返回基础工具箱。
     *
     * <p>TODO-222 起双范式分支（互斥——范式路由清单不重叠，secret 分支仅在控制分支未命中时评估）：
     * 控制范式 → search_security_config + read_source_file（跨文件鉴权证据）；
     * 秘密范式（硬编码凭证族）→ read_source_file + grep_source（常量用途/配置覆盖）。
     * 两分支共用隔离纪律：scopedView 复制注册表不回写共享 Bean，非命中范式工具面零变化。</p>
     *
     * <p>TODO-224：前置通用归档读分支——archiveReadToolsEnabled 开启时 read_source_file/grep_source
     * 对<b>所有范式</b>（含常规 SAST 污点缺陷）挂载：污点判真/判伪常需链外事实（全局拦截器/
     * 常量定义/配置放行），此前仅控制/秘密范式有"眼睛"。范式分支在通用分支之上叠加
     * （secret 分支与通用分支工具重合，直接复用）。</p>
     *
     * @param baseToolbox       共享审计工具箱（可为 null——图设施缺席时装配侧本就不注入）
     * @param ctx               审计上下文（范式标记 + 归档会话）
     * @param enabled           控制范式开关 ai.audit.control-paradigm-tools.enabled（默认 false=零漂移）
     * @param library           安全配置模式库（null=内置默认层；仅控制范式消费）
     * @param secretToolsEnabled 秘密范式开关 ai.audit.secret-paradigm-tools.enabled（默认 false=零漂移）
     * @param archiveReadToolsEnabled 通用归档读开关 ai.audit.archive-read-tools.enabled（默认 false=零漂移）
     */
    public static AgentToolbox derive(AgentToolbox baseToolbox, NativeAgentAuditContext ctx, boolean enabled,
                                      SecurityConfigPatternLibrary library, boolean secretToolsEnabled,
                                      boolean archiveReadToolsEnabled) {
        if (baseToolbox == null || ctx == null || ctx.getArchiveSession() == null) {
            return baseToolbox;
        }
        // TODO-224 前置通用分支：read/grep 全范式常驻（scopedView 隔离纪律同下）
        AgentToolbox effective = baseToolbox;
        if (archiveReadToolsEnabled) {
            AgentToolbox scoped = baseToolbox.scopedView(null);
            scoped.register(ArchiveSearchTools.readSourceFile(ctx.getArchiveSession()));
            scoped.register(ArchiveSearchTools.grepSource(ctx.getArchiveSession()));
            scoped.register(ArchiveSearchTools.discoverSource(ctx.getArchiveSession()));
            effective = scoped;
        }
        if (enabled && ctx.isControlParadigm()) {
            AgentToolbox scoped = effective.scopedView(null);
            scoped.register(ArchiveSearchTools.searchSecurityConfig(ctx.getArchiveSession(), library));
            scoped.register(ArchiveSearchTools.discoverSource(ctx.getArchiveSession()));
            scoped.register(ArchiveSearchTools.grepSource(ctx.getArchiveSession()));
            scoped.register(ArchiveSearchTools.readSourceFile(ctx.getArchiveSession()));
            return scoped;
        }
        if (secretToolsEnabled && ctx.isSecretParadigm()) {
            if (effective != baseToolbox) {
                return effective; // 通用分支已含 read/grep——secret 分支工具集重合，直接复用
            }
            AgentToolbox scoped = baseToolbox.scopedView(null);
            scoped.register(ArchiveSearchTools.readSourceFile(ctx.getArchiveSession()));
            scoped.register(ArchiveSearchTools.grepSource(ctx.getArchiveSession()));
            return scoped;
        }
        return effective;
    }
}
