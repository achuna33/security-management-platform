package com.codeaudit.code_audit_backend.audit.ai.lang;

import com.codeaudit.code_audit_backend.audit.ai.skill.AuditSkillRegistry;
import com.codeaudit.code_audit_backend.audit.ai.skill.SkillManifest;
import com.codeaudit.code_audit_backend.audit.ai.skill.SkillTier;
import com.codeaudit.code_audit_backend.analysis.LanguageCodes;
import com.codeaudit.code_audit_backend.config.AuditPromptDefaults;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/**
 * 语言规范组装器:为 Dify inputs.language_spec 槽位产出
 * 「语言签名规范 + 语言专项审计规则」全文。
 *
 * <p>单一事实源:签名规范为 {@link AuditPromptDefaults} 内置常量
 * (java 段逐字迁移自 DEFAULT_TEMPLATE,作为零回归对拍基线);
 * 语言专项规则取 skills/lang-*-rules.yml 的 promptSection(经
 * {@link AuditSkillRegistry}),不在此处另维护副本。
 * 单段硬帽 {@value #MAX_SPEC_CHARS} 字符,超限截断并标注。
 */
@Component
@Slf4j
@RequiredArgsConstructor
public class LanguageSpecComposer {

    /** 单语言段(签名规范+规则)硬帽,防撑爆 Dify paragraph input。 */
    public static final int MAX_SPEC_CHARS = 6000;
    private static final String TRUNCATION_NOTE = "\n〔语言规范超长已截断，完整版见 skills/lang-*-rules.yml〕";

    private final AuditSkillRegistry skillRegistry;

    /**
     * 组装语言规范全文;language 为空时返回 default 中立段。
     * 注意:这里不套用 LanguageCodes 的「空默认 java」语义——detect 层已把
     * 空项目语言判为 java,Composer 收到空串意味着槽位未填,应给 default 段。
     */
    public String compose(String language) {
        String normalized = (language == null || language.trim().isEmpty())
                ? "" : AuditLanguageResolver.normalize(language);
        String code = normalized.isEmpty() ? "default" : normalized;
        String signatureSpec = signatureSpecFor(normalized);
        List<SkillManifest> langSkills = languageSkills(normalized);

        StringBuilder sb = new StringBuilder();
        sb.append("## 语言签名规范（").append(code).append("）\n");
        sb.append(signatureSpec.trim()).append('\n');
        if (!langSkills.isEmpty()) {
            sb.append('\n').append("## ").append(displayName(code)).append(" 专项审计增强规则\n");
            sb.append("（用于更准确地识别 Sink 与有效过滤，不放宽任何终局条件）\n");
            for (SkillManifest skill : langSkills) {
                String section = skill.getPromptSection();
                if (StringUtils.hasText(section)) {
                    sb.append(section.trim()).append('\n');
                }
            }
        }
        String result = sb.toString();
        if (result.length() > MAX_SPEC_CHARS) {
            result = result.substring(0, MAX_SPEC_CHARS) + TRUNCATION_NOTE;
            log.warn("语言规范超长截断 language={} chars>{}", code, MAX_SPEC_CHARS);
        }
        return result;
    }

    private static String signatureSpecFor(String normalized) {
        if (AuditLanguageResolver.GO.equals(normalized)) {
            return AuditPromptDefaults.SIGNATURE_SPEC_GO;
        }
        if (AuditLanguageResolver.JAVA.equals(normalized)) {
            return AuditPromptDefaults.SIGNATURE_SPEC_JAVA;
        }
        return AuditPromptDefaults.SIGNATURE_SPEC_DEFAULT;
    }

    /** 语言维技能:lang-* 命名、PROMPT 层、triggers.languages 限定到该语言(排除 all 通配)。 */
    private List<SkillManifest> languageSkills(String normalized) {
        List<SkillManifest> matched = new ArrayList<>();
        if (normalized.isEmpty()) {
            return matched;
        }
        List<String> compatible = LanguageCodes.compatibleRuleLanguages(normalized);
        for (SkillManifest skill : skillRegistry.all()) {
            if (skill == null || skill.getTier() != SkillTier.PROMPT
                    || !StringUtils.hasText(skill.getPromptSection())
                    || skill.getId() == null || !skill.getId().startsWith("lang-")) {
                continue;
            }
            List<String> languages = skill.getTriggers() != null
                    ? skill.getTriggers().getLanguages() : null;
            if (languages == null || languages.isEmpty() || languages.contains("all")) {
                continue;
            }
            boolean hits = languages.stream().anyMatch(lang ->
                    lang != null && compatible.contains(AuditLanguageResolver.normalize(lang)));
            if (hits) {
                matched.add(skill);
            }
        }
        matched.sort(Comparator.comparingInt(SkillManifest::getOrder)
                .thenComparing(SkillManifest::getId));
        return matched;
    }

    private static String displayName(String code) {
        if (AuditLanguageResolver.GO.equals(code)) {
            return "Go";
        }
        if (AuditLanguageResolver.JAVA.equals(code)) {
            return "Java";
        }
        if ("php".equals(code)) {
            return "PHP";
        }
        return code;
    }
}
