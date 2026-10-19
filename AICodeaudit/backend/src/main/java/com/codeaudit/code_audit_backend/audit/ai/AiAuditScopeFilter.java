package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.service.impl.ProjectConfigServiceImpl;

import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;

/**
 * AI 审计高级范围过滤（项目配置「AI 审计 → 高级」）：
 * 漏洞类型白名单 + 危害等级白名单（两个范围<b>并集相加</b>）+ Web 输入源模式，
 * 仅约束批量与扫描后自动派发的候选范围。
 * <ul>
 *   <li>命中任一所选类型 或 任一所选等级的候选即通过（范围相加）；仅一边有值时由该边单独决定；</li>
 *   <li>未配置（各维度全空）→ 不过滤，全部候选按现有流程进入 AI 审核（存量行为不变）；</li>
 *   <li>显式点名（defectIds 手动勾选的漏洞）不经过本过滤，与置信度阈值旁路同口径；</li>
 *   <li>类型/等级比对忽略大小写（台账 severity 大小写混杂）；severity 缺失的候选仅在
 *       等级维度不命中，仍可经类型维度通过；Web 输入源以 {@code inputSourceMark == WEB}
 *       判定，EXCLUDE_WEB 时 null/UNKNOWN 等非 WEB 标记均放行。</li>
 * </ul>
 */
public final class AiAuditScopeFilter {

    public static final String WEB_SOURCE_ONLY_WEB = "ONLY_WEB";
    public static final String WEB_SOURCE_EXCLUDE_WEB = "EXCLUDE_WEB";
    private static final String WEB_INPUT_SOURCE_MARK = "WEB";

    private final Set<String> vulnTypes;
    private final Set<String> severities;
    private final String webSourceMode;

    private AiAuditScopeFilter(Set<String> vulnTypes, Set<String> severities, String webSourceMode) {
        this.vulnTypes = vulnTypes;
        this.severities = severities;
        this.webSourceMode = webSourceMode;
    }

    public static AiAuditScopeFilter inactive() {
        return new AiAuditScopeFilter(Collections.emptySet(), Collections.emptySet(), null);
    }

    public static AiAuditScopeFilter fromConfig(ProjectConfigDTO config) {
        if (config == null) {
            return inactive();
        }
        // 复用配置侧归一化（trim/统一大写/等级合法性校验/去重），再按大写拆成匹配集合
        Set<String> vulnTypes = splitToSet(
                ProjectConfigServiceImpl.normalizeFilterCsv(config.getAiAuditFilterVulnTypes(), false));
        Set<String> severities = splitToSet(
                ProjectConfigServiceImpl.normalizeFilterCsv(config.getAiAuditFilterSeverities(), true));
        String webSourceMode = ProjectConfigServiceImpl
                .normalizeWebSourceFilterMode(config.getAiAuditFilterWebSource());
        return new AiAuditScopeFilter(vulnTypes, severities, webSourceMode);
    }

    /** 任一维度有值即激活；未激活 = 不过滤（全部放行）。 */
    public boolean isActive() {
        return !vulnTypes.isEmpty() || !severities.isEmpty() || webSourceMode != null;
    }

    /**
     * 是否依赖 {@code inputSourceMark}（运行时从 finding 证据派生，不落库）。
     * 取数方据此决定是否对候选列表做证据富化——避免无 Web 维度过滤时的全量证据加载开销。
     */
    public boolean needsInputSourceMark() {
        return webSourceMode != null;
    }

    /** 漏洞是否通过过滤；仅对批量/自动派发候选调用，显式点名候选旁路本方法。 */
    public boolean matches(VulnerabilityDTO vuln) {
        if (vuln == null) {
            return false;
        }
        if (!vulnTypes.isEmpty() || !severities.isEmpty()) {
            // 类型与等级两个范围并集相加：命中任一即通过
            boolean typeHit = !vulnTypes.isEmpty() && vulnTypes.contains(upper(vuln.getType()));
            boolean severityHit = !severities.isEmpty() && severities.contains(upper(vuln.getSeverity()));
            if (!typeHit && !severityHit) {
                return false;
            }
        }
        if (webSourceMode != null) {
            boolean web = WEB_INPUT_SOURCE_MARK.equalsIgnoreCase(trim(vuln.getInputSourceMark()));
            if (WEB_SOURCE_ONLY_WEB.equals(webSourceMode) && !web) {
                return false;
            }
            if (WEB_SOURCE_EXCLUDE_WEB.equals(webSourceMode) && web) {
                return false;
            }
        }
        return true;
    }

    /** 日志观测用摘要；未激活返回空串。 */
    public String describe() {
        if (!isActive()) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        if (!vulnTypes.isEmpty()) {
            sb.append("vulnTypes=").append(vulnTypes);
        }
        if (!severities.isEmpty()) {
            if (sb.length() > 0) {
                sb.append(", ");
            }
            sb.append("severities=").append(severities);
        }
        if (webSourceMode != null) {
            if (sb.length() > 0) {
                sb.append(", ");
            }
            sb.append("webSource=").append(webSourceMode);
        }
        return sb.toString();
    }

    private static Set<String> splitToSet(String csv) {
        if (csv == null || csv.trim().isEmpty()) {
            return Collections.emptySet();
        }
        Set<String> set = new LinkedHashSet<>();
        Arrays.stream(csv.split(","))
                .map(AiAuditScopeFilter::upper)
                .forEach(set::add);
        return set;
    }

    private static String trim(String value) {
        return value != null ? value.trim() : "";
    }

    private static String upper(String value) {
        String trimmed = trim(value);
        return trimmed.isEmpty() ? "" : trimmed.toUpperCase(Locale.ROOT);
    }
}
