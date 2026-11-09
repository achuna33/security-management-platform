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

    private ControlParadigmToolboxFactory() {
    }

    /** 兼容重载：内置默认模式库（等价 PR-A 行为）。 */
    public static AgentToolbox derive(AgentToolbox baseToolbox, NativeAgentAuditContext ctx, boolean enabled) {
        return derive(baseToolbox, ctx, enabled, null);
    }

    /**
     * 派生生效工具箱：三条件全满足时返回挂载检索工具的 scoped 视图，否则原样返回基础工具箱。
     *
     * @param baseToolbox 共享审计工具箱（可为 null——图设施缺席时装配侧本就不注入）
     * @param ctx         审计上下文（范式标记 + 归档会话）
     * @param enabled     行为开关 ai.audit.control-paradigm-tools.enabled（默认 false=零漂移）
     * @param library     安全配置模式库（null=内置默认层）
     */
    public static AgentToolbox derive(AgentToolbox baseToolbox, NativeAgentAuditContext ctx, boolean enabled,
                                      SecurityConfigPatternLibrary library) {
        if (baseToolbox == null || !enabled || ctx == null
                || !ctx.isControlParadigm() || ctx.getArchiveSession() == null) {
            return baseToolbox;
        }
        AgentToolbox scoped = baseToolbox.scopedView(null);
        scoped.register(ArchiveSearchTools.searchSecurityConfig(ctx.getArchiveSession(), library));
        scoped.register(ArchiveSearchTools.readSourceFile(ctx.getArchiveSession()));
        return scoped;
    }
}
