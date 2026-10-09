package com.codeaudit.code_audit_backend.audit.ai.skill;

import com.codeaudit.code_audit_backend.analysis.LanguageCodes;
import lombok.Data;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/**
 * 技能触发条件：任一维度缺省即通配。
 * <p>
 * languages 经 {@link LanguageCodes#compatibleRuleLanguages(String)} 别名组匹配（java 命中 java源码/java字节码/all 等）；
 * defectTypes 大小写不敏感双向 contains（如 [SQL注入] 命中 "SQL注入漏洞"）；
 * engines 与静态分析引擎编码精确匹配（大小写不敏感）。
 */
@Data
public class SkillTriggers {

    /** 适用语言别名（空 = 全部语言） */
    private List<String> languages = new ArrayList<>();

    /** 适用缺陷类型关键词（空 = 全部类型） */
    private List<String> defectTypes = new ArrayList<>();

    /** 适用引擎编码（空 = 全部引擎） */
    private List<String> engines = new ArrayList<>();

    public boolean matches(String language, String defectType, String engineCode) {
        return matchesLanguage(language)
                && matchesDefectType(defectType)
                && matchesEngine(engineCode);
    }

    /**
     * 对话触发：语言维度照常约束，缺陷类型维度改为关键词命中用户消息文本。
     * 与缺陷审计不同，defectTypes 为空的通配技能在对话中恒不命中——
     * 避免通用问答被审计规则污染（通配技能仍只作用于缺陷审计）。
     */
    public boolean matchesChat(String language, String message) {
        return matchesLanguage(language) && matchesChatMessage(message);
    }

    private boolean matchesLanguage(String language) {
        if (languages == null || languages.isEmpty()) {
            return true;
        }
        // 项目语言为空时视为未知，仅无语言限制的技能命中，避免语言规则误伤
        if (language == null || language.trim().isEmpty()) {
            return false;
        }
        List<String> compatible = LanguageCodes.compatibleRuleLanguages(language.trim());
        for (String declared : languages) {
            if (declared == null || declared.trim().isEmpty()) {
                continue;
            }
            String normalized = declared.trim().toLowerCase(Locale.ROOT);
            if ("all".equals(normalized)) {
                return true;
            }
            for (String alias : compatible) {
                if (alias != null && alias.toLowerCase(Locale.ROOT).equals(normalized)) {
                    return true;
                }
            }
        }
        return false;
    }

    private boolean matchesDefectType(String defectType) {
        if (defectTypes == null || defectTypes.isEmpty()) {
            return true;
        }
        if (defectType == null || defectType.trim().isEmpty()) {
            return false;
        }
        String actual = defectType.trim().toLowerCase(Locale.ROOT);
        for (String declared : defectTypes) {
            if (declared == null || declared.trim().isEmpty()) {
                continue;
            }
            String expected = declared.trim().toLowerCase(Locale.ROOT);
            if (actual.equals(expected) || actual.contains(expected) || expected.contains(actual)) {
                return true;
            }
        }
        return false;
    }

    /** 对话消息关键词命中（大小写不敏感 contains；命中词供日志回显）。 */
    public boolean matchesChatMessage(String message) {
        return !chatMatchedKeywords(message).isEmpty();
    }

    /** 返回出现在用户消息文本中的已声明关键词（保持声明顺序，去重）。 */
    public List<String> chatMatchedKeywords(String message) {
        List<String> matched = new ArrayList<>();
        if (defectTypes == null || defectTypes.isEmpty()
                || message == null || message.trim().isEmpty()) {
            return matched;
        }
        String normalizedMessage = message.toLowerCase(Locale.ROOT);
        for (String declared : defectTypes) {
            if (declared == null || declared.trim().isEmpty()) {
                continue;
            }
            String keyword = declared.trim().toLowerCase(Locale.ROOT);
            if (normalizedMessage.contains(keyword) && !matched.contains(keyword)) {
                matched.add(keyword);
            }
        }
        return matched;
    }

    private boolean matchesEngine(String engineCode) {
        if (engines == null || engines.isEmpty()) {
            return true;
        }
        if (engineCode == null || engineCode.trim().isEmpty()) {
            return false;
        }
        String actual = engineCode.trim().toLowerCase(Locale.ROOT);
        for (String declared : engines) {
            if (declared != null && declared.trim().toLowerCase(Locale.ROOT).equals(actual)) {
                return true;
            }
        }
        return false;
    }

    public static SkillTriggers empty() {
        SkillTriggers triggers = new SkillTriggers();
        triggers.setLanguages(Collections.<String>emptyList());
        triggers.setDefectTypes(Collections.<String>emptyList());
        triggers.setEngines(Collections.<String>emptyList());
        return triggers;
    }
}
