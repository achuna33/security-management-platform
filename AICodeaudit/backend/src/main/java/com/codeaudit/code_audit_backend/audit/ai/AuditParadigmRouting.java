package com.codeaudit.code_audit_backend.audit.ai;

/**
 * TODO-212/PR-A（TODO-213）：审计范式路由判定——单一事实源。
 *
 * <p>2026-11-01 范式路由引入时判定式内联在 {@link AuditPromptBuilder}（prompt 侧）；
 * 本类抽出后供三处共用，防漂移：</p>
 * <ul>
 *   <li>{@link AuditPromptBuilder}：prompt 追加「控制存在性范式切换」段；</li>
 *   <li>主轨道 Agent 工具箱条件装配（NativeAgentRuntime 控制范式缺陷注册检索工具，
 *       决策树「用 search_security_config 获取跨文件上下文」的指令由此获得工具面）；</li>
 *   <li>编排器（NativeAgentAuditContext 范式标记）。</li>
 * </ul>
 *
 * <p>语义与原内联实现零漂移：漏洞类型大写化后子串包含匹配（AUTH_BYPASS 同时覆盖
 * JWT_AUTH_BYPASS 等派生类型名）。</p>
 *
 * <p>TODO-222（2026-11-11）新增「秘密存在性范式」：硬编码凭证族
 * （{@link #isSecretParadigm}）——判定对象是代码/配置中的常量值本身，
 * 不存在外部可控污点源，污点三段论同样结构性不适用，改用三问
 * （secret_realness / credential_usage / exposure_context）。
 * 消费面与控制范式同构：prompt 切换段（AuditPromptBuilder）、事实注入
 * （SecretRealnessFactsService → CallChainAuditContext.secretRealnessFacts）、
 * 工具箱条件装配（read_source_file + grep_source）、对抗复核门。
 * WEAK_PASSWORD（弱比较/弱哈希/弱随机）仍归控制范式，硬编码族归秘密范式，两者互斥。</p>
 */
public final class AuditParadigmRouting {

    private AuditParadigmRouting() {
    }

    /**
     * 是否为「控制缺失型」漏洞——不存在危险函数调用（sink），污点三段论结构性不适用，
     * 改用控制存在性范式（authz_present / ownership_binding / client_trust_violation）。
     *
     * @param vulnType 漏洞类型名（大小写不敏感；null/空视为非控制范式）
     */
    public static boolean isControlParadigm(String vulnType) {
        if (vulnType == null || vulnType.trim().isEmpty()) {
            return false;
        }
        String upperType = vulnType.toUpperCase();
        return upperType.contains("AUTH_BYPASS")
                || upperType.contains("IDOR")
                || upperType.contains("BUSINESS_LOGIC")
                || upperType.contains("WEAK_PASSWORD")
                || upperType.contains("SESSION_FIXATION")
                || upperType.contains("SENSITIVE_DATA_EXPOSURE")
                || upperType.contains("INFORMATION_LEAK");
    }

    /**
     * 是否为「敏感值存在型」漏洞——判定对象是代码/配置中的常量值本身（CWE-798 口径），
     * 不存在外部可控污点源，污点三段论结构性不适用，
     * 改用秘密存在性范式（secret_realness / credential_usage / exposure_context）。
     *
     * <p>TODO-222：HARDCODED_CREDENTIAL 覆盖 HARDCODED_CREDENTIALS 及派生名；
     * HARDCODED_SECRET 覆盖 worker 侧别名（VulnerabilityTypeCatalog 归一前的形态）。
     * type 字段实际形态是「类型码 — 描述」（CallChainCodeExtractor#buildTypeLabel），
     * 子串匹配天然兼容。</p>
     *
     * @param vulnType 漏洞类型名（大小写不敏感；null/空视为非秘密范式）
     */
    public static boolean isSecretParadigm(String vulnType) {
        if (vulnType == null || vulnType.trim().isEmpty()) {
            return false;
        }
        String upperType = vulnType.toUpperCase();
        return upperType.contains("HARDCODED_CREDENTIAL")
                || upperType.contains("HARDCODED_SECRET")
                || upperType.contains("HARDCODED_PASSWORD");
    }
}
