package com.codeaudit.code_audit_backend.audit.ai.lang;

import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.util.Collections;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

/**
 * 语言槽位准入策略（已固化全量）。
 *
 * <p>原灰度开关 {@code ai.audit.language-spec-in-inputs} /
 * {@code ai.audit.language-slot-project-ids} 于 2026-09-12 退役：
 * 语言槽填充对所有项目默认生效，不再受开关与白名单控制
 * （docs/multi-language-dify-audit-dsl-design.md §12）。
 *
 * <p>本组件保留两项职责：
 * <ul>
 *   <li>项目级语言强制覆盖 {@code ai.audit.language-overrides}（业务配置，非灰度）；</li>
 *   <li>项目语言归一准入：有项目语言或 override → 归一后 ALLOW；
 *       皆空 → ALLOW("")，由 Orchestrator 用调用链 ctx.language 判定；
 *       配置了无法归一的语言 → DENY（跳过填充并 WARN，不阻断审计）。</li>
 * </ul>
 */
@Component
@Slf4j
public class LanguageSlotPolicy {

    /**
     * 项目级语言强制覆盖，格式 {@code projectId:lang,projectId:lang}，
     * 例如 {@code 12:go,34:php}。
     */
    @Value("${ai.audit.language-overrides:}")
    private String languageOverrides;

    /**
     * 项目语言覆盖；未配置返回 null。
     */
    public String languageOverride(Long projectId) {
        if (projectId == null) {
            return null;
        }
        String mapped = overrideMap().get(projectId);
        return StringUtils.hasText(mapped) ? mapped : null;
    }

    /**
     * 解析用于 detect / 技能匹配的项目语言：override &gt; project.language。
     */
    public String resolveConfiguredLanguage(Long projectId, String projectLanguage) {
        String override = languageOverride(projectId);
        if (StringUtils.hasText(override)) {
            return override;
        }
        return StringUtils.hasText(projectLanguage) ? projectLanguage.trim() : null;
    }

    /**
     * 准入（全量）：语言槽无条件允许填充。
     * 有项目语言或 override → 归一后 ALLOW；
     * 皆空 → ALLOW("")，由 Orchestrator 用调用链 ctx.language 判定；
     * 配置语言无法归一 → DENY（跳过填充，不阻断审计本身）。
     */
    public Admission admit(Long projectId, String projectLanguage) {
        String configured = resolveConfiguredLanguage(projectId, projectLanguage);
        if (!StringUtils.hasText(configured)) {
            log.debug("语言槽准入：项目语言为空，交由调用链 ctx 判定 language projectId={}", projectId);
            return Admission.allow("");
        }
        String normalized = AuditLanguageResolver.normalize(configured);
        if (!StringUtils.hasText(normalized)) {
            log.warn("语言槽位准入失败：无法归一项目语言 projectId={} raw={}", projectId, configured);
            return Admission.deny("unrecognized project language: " + configured);
        }
        return Admission.allow(normalized);
    }

    private Map<Long, String> overrideMap() {
        if (!StringUtils.hasText(languageOverrides)) {
            return Collections.emptyMap();
        }
        Map<Long, String> map = new HashMap<>();
        for (String part : languageOverrides.split(",")) {
            if (!StringUtils.hasText(part) || !part.contains(":")) {
                continue;
            }
            String[] kv = part.trim().split(":", 2);
            if (kv.length != 2) {
                continue;
            }
            try {
                Long id = Long.valueOf(kv[0].trim());
                String lang = kv[1].trim().toLowerCase(Locale.ROOT);
                if (StringUtils.hasText(lang)) {
                    map.put(id, lang);
                }
            } catch (NumberFormatException ignored) {
                // skip malformed entry
            }
        }
        return map;
    }

    /** 槽位填充准入结果。 */
    public static final class Admission {
        public enum Kind { ALLOW, DENY }

        private final Kind kind;
        private final String language;
        private final String reason;

        private Admission(Kind kind, String language, String reason) {
            this.kind = kind;
            this.language = language;
            this.reason = reason;
        }

        public static Admission allow(String language) {
            return new Admission(Kind.ALLOW, language, null);
        }

        public static Admission deny(String reason) {
            return new Admission(Kind.DENY, null, reason);
        }

        public boolean shouldFill() {
            return kind == Kind.ALLOW;
        }

        public String getLanguage() {
            return language;
        }

        public String getReason() {
            return reason;
        }

        public Kind getKind() {
            return kind;
        }
    }
}
