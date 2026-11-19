package com.codeaudit.code_audit_backend.audit.patrol.coverage;

import com.codeaudit.code_audit_backend.scan.inventory.AuthzControlRegistry;
import com.codeaudit.code_audit_backend.scan.inventory.AuthzCoverageComputer;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 同源注册路径观察的呈现层，路径候选不授予运行时适用或有效性资格。
 *
 * <p>纪律：事实注入不裁决——UNKNOWN 文案显式禁止「把矩阵没有当无防护」；
 * control_effective 与实际入口作用域仍须独立核验。</p>
 */
public final class AuthzCoverageFacts {
    public static final String VERSION = "legacy-control-observation/2";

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
                String previous = facts.get(entry.getLogicalId());
                facts.put(entry.getLogicalId(), previous == null ? fact : previous + "\n" + fact);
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
        if (registry == null) return null;
        StringBuilder sb = new StringBuilder("【同源控制注册观察（路径候选，不是控制存在性或有效性证明）】");
        sb.append("observedEntry=").append(LegacyEntryIdentity.key(entry));
        sb.append(" pathCandidate=").append(verdict.coverage());
        sb.append(" route=").append(entry.getRoute()).append(" httpMethod=").append(entry.getHttpMethod());
        sb.append(" extractionState=").append(registry.extractionState());
        sb.append(" extractionDebts=").append(registry.extractionDebts());
        sb.append(" applicability=UNRESOLVED control_effective=UNRESOLVED");
        for (AuthzControlRegistry.Registration reg : verdict.matched()) {
            sb.append("\n  - ").append(reg.kind())
                    .append(" include=").append(reg.includePatterns())
                    .append(" exclude=").append(reg.excludePatterns().isEmpty()
                            ? "[]" : reg.excludePatterns())
                    .append(" src=").append(reg.sourceRef());
        }
        sb.append("\n提取面限于有界Java/Spring与Servlet XML文本；UNKNOWN或空表不代表无防护，")
                .append("EXCLUDED只描述候选模式的排除，不否定其他层。应用初始化、实际作用域、框架匹配语义、")
                .append("实现路径与适用政策须分别以源码核验，可用search_security_config/read_source_file补证后独立判断。");
        return sb.toString();
    }
}
