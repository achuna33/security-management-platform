package com.codeaudit.code_audit_backend.audit.patrol.coverage;

import com.codeaudit.code_audit_backend.scan.inventory.AuthzControlRegistry;
import com.codeaudit.code_audit_backend.scan.inventory.AuthzCoverageComputer;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * TODO-212/PR-C（TODO-215）：覆盖事实的 prompt 呈现层——把确定性判定翻译成
 * 「LLM 该做什么」的指令（COVERED=只论证有效性；UNKNOWN=仍须检索自证）。
 *
 * <p>纪律：事实注入不裁决——UNKNOWN 文案显式禁止「把矩阵没有当无防护」；
 * COVERED 文案禁止「把注册存在当有效」（control_effective 仍是 LLM 的论证责任）。</p>
 */
public final class AuthzCoverageFacts {

    private AuthzCoverageFacts() {
    }

    /** 批次级预计算：logicalId → 该入口的事实段（null=未参与/不可判——不注入）。 */
    public static Map<String, String> batchFacts(List<com.codeaudit.code_audit_backend.scan.inventory.EntryRecord> entries,
                                                 AuthzControlRegistry registry) {
        Map<String, String> facts = new LinkedHashMap<String, String>();
        if (entries == null || registry == null) {
            return facts;
        }
        for (com.codeaudit.code_audit_backend.scan.inventory.EntryRecord entry : entries) {
            String fact = entryFact(entry, registry);
            if (fact != null) {
                facts.put(entry.getLogicalId(), fact);
            }
        }
        return facts;
    }

    /** 单入口事实段；不可判（无路由）返回 null（调用方不注入，走现行为）。 */
    public static String entryFact(com.codeaudit.code_audit_backend.scan.inventory.EntryRecord entry,
                                   AuthzControlRegistry registry) {
        if (entry == null) {
            return null;
        }
        AuthzCoverageComputer.Verdict verdict =
                AuthzCoverageComputer.coverageOf(entry.getRoute(), registry);
        if (verdict.coverage() == AuthzCoverageComputer.Coverage.UNKNOWN) {
            if (registry.isEmpty() || entry.getRoute() == null || entry.getRoute().trim().isEmpty()) {
                return null; // 无注册表/无路由：不注入（与未开启时行为一致）
            }
            return "【鉴权控制覆盖事实（服务端确定性计算）】coverage=UNKNOWN：提取面"
                    + "（Spring addInterceptors/@WebFilter/web.xml filter-mapping/security-constraint）"
                    + "内无覆盖路由 " + entry.getRoute() + " 的注册——这是「提取面内未见」，不是「无防护」；"
                    + "仍必须用 search_security_config 检索自证（提取面外的框架形态如 sa-token 路由拦截/"
                    + "自研网关不在矩阵内），按证据裁决。";
        }
        StringBuilder sb = new StringBuilder("【鉴权控制覆盖事实（服务端确定性计算，非 LLM 推断）】");
        sb.append("coverage=").append(verdict.coverage());
        sb.append("：路由 ").append(entry.getRoute()).append(" 命中注册——");
        if (verdict.coverage() == AuthzCoverageComputer.Coverage.EXCLUDED) {
            sb.append("但被显式 exclude 排除（该注册不生效）。覆盖存在性由你用检索证据另行论证"
                    + "（可能存在提取面外的其他控制层）。");
            return sb.toString();
        }
        for (AuthzControlRegistry.Registration reg : verdict.matched()) {
            sb.append("\n  - ").append(reg.kind())
                    .append(" include=").append(reg.includePatterns())
                    .append(" exclude=").append(reg.excludePatterns().isEmpty()
                            ? "[]" : reg.excludePatterns())
                    .append(" src=").append(reg.sourceRef());
        }
        sb.append("\n鉴权控制的「存在性与层级」已由上述注册事实确定——你的剩余论证责任是 control_effective：")
                .append("该拦截器/过滤器是否真正执行鉴权（可被伪造/可选未注入默认放行/顺序错误/仅记录不拦截），")
                .append("须读取其实现源码（read_source_file）后裁决，不得仅凭注册存在判「不是漏洞」。");
        return sb.toString();
    }
}
