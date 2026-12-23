package com.codeaudit.code_audit_backend.analysis.rule;

import com.codeaudit.code_audit_backend.analysis.LanguageCodes;
import com.codeaudit.code_audit_backend.entity.SastRule;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

@Slf4j
@Component
public class SastRuleSchemaValidator {

    public enum MigrationStatus {
        MIGRATED,
        MANUAL_ACTION,
        DISABLED
    }

    public void prepareForWrite(SastRule rule) {
        if (rule == null) {
            throw new IllegalArgumentException("规则不能为空");
        }
        normalizeStructuredFields(rule);
        if (!isJavaExecutableRule(rule)) {
            if (!StringUtils.hasText(rule.getPattern())) {
                throw new IllegalArgumentException("规则模式不能为空");
            }
            if (rule.getRuleSchemaVersion() == null) {
                rule.setRuleSchemaVersion(1);
            }
            return;
        }

        Assessment assessment = assess(rule);
        if (!StringUtils.hasText(rule.getMethodSinkPattern())
                && assessment.getStatus() == MigrationStatus.MIGRATED) {
            applyAssessment(rule, assessment);
        }
        validateRegex("Method Sink", rule.getMethodSinkPattern());
        validateOptionalRegex("Source", rule.getSourcePattern());
        validateOptionalRegex("Sanitizer", rule.getSanitizerPattern());
        validatePatternList("Source", rule.getSourcePattern());
        validatePatternList("Sanitizer", rule.getSanitizerPattern());
        validateOptionalRegex("源码文本", rule.getSourceCodePattern());
        warnOnSourcePatternSinkLeak(rule);

        if (rule.isEnabled() && !StringUtils.hasText(rule.getMethodSinkPattern())) {
            throw new IllegalArgumentException(
                    "启用的Java默认引擎规则必须配置 methodSinkPattern；源码文本正则请放入 sourceCodePattern，不能作为方法Sink执行");
        }
        if (Boolean.TRUE.equals(rule.getSourceRequired()) && !StringUtils.hasText(rule.getSourcePattern())) {
            throw new IllegalArgumentException(
                    "sourceRequired 规则必须配置 sourcePattern（源语义强制的匹配依据）");
        }
        if (StringUtils.hasText(rule.getMethodSinkPattern())) {
            rule.setPattern(rule.getMethodSinkPattern());
        } else if (!StringUtils.hasText(rule.getPattern())) {
            rule.setPattern(StringUtils.hasText(rule.getSourceCodePattern())
                    ? rule.getSourceCodePattern() : "^$");
        }
        rule.setRuleSchemaVersion(DefaultSastRuleCatalog.SCHEMA_VERSION);
    }

    /**
     * 防呆告警（finding 22816 双报的病灶形态）：sourcePattern 的备选分支同时出现在
     * sinkPattern 里——源 API 混进汇正则会让「链尾是源调用」的链也按汇命中（反向错配），
     * 且源语义从未被执行（宽匹配）。只告警不阻断：历史上确实有规则靠这种写法工作。
     */
    static String detectSourcePatternSinkLeak(String sourcePattern, String sinkPattern) {
        if (!StringUtils.hasText(sourcePattern) || !StringUtils.hasText(sinkPattern)) {
            return null;
        }
        String sink = sinkPattern.replace("\\.", ".");
        for (String branch : sourcePattern.replace("(?:", "").replace(")", "").split("\\|")) {
            String token = branch.trim();
            if (token.isEmpty()) {
                continue;
            }
            String readable = token.replace("\\.", ".");
            if (sink.contains(readable)) {
                return "sourcePattern 备选 [" + token + "] 同时出现在 sinkPattern 中："
                        + "源 API 混进汇正则会造成链尾是源调用的链被当作 Sink 命中（反向错配），"
                        + "且该源语义从未被执行；建议 sink 收窄并把源约束交给 sourcePattern"
                        + "（必要时开启 sourceRequired）";
            }
        }
        return null;
    }

    private void warnOnSourcePatternSinkLeak(SastRule rule) {
        String warning = detectSourcePatternSinkLeak(rule.getSourcePattern(), rule.getMethodSinkPattern());
        if (warning != null) {
            log.warn("规则 [{}] {}", safeName(rule), warning);
        }
    }

    public String resolveMethodSinkPattern(SastRule rule) {
        if (rule == null) {
            throw new IllegalArgumentException("规则不能为空");
        }
        if (StringUtils.hasText(rule.getMethodSinkPattern())) {
            validateRegex("Method Sink", rule.getMethodSinkPattern());
            return rule.getMethodSinkPattern().trim();
        }
        Assessment assessment = assess(rule);
        if (assessment.getStatus() != MigrationStatus.MIGRATED
                || !StringUtils.hasText(assessment.getMethodSinkPattern())) {
            throw new IllegalArgumentException("规则缺少可解释的 methodSinkPattern: " + safeName(rule));
        }
        return assessment.getMethodSinkPattern();
    }

    public Assessment assess(SastRule rule) {
        if (rule == null) {
            return Assessment.disabled("规则为空");
        }
        String configuredSink = trimToNull(rule.getMethodSinkPattern());
        if (configuredSink != null) {
            try {
                validateRegex("Method Sink", configuredSink);
                validateOptionalRegex("Source", rule.getSourcePattern());
                validateOptionalRegex("Sanitizer", rule.getSanitizerPattern());
                validatePatternList("Source", rule.getSourcePattern());
                validatePatternList("Sanitizer", rule.getSanitizerPattern());
                validateOptionalRegex("源码文本", rule.getSourceCodePattern());
                return Assessment.migrated(configuredSink,
                        trimToNull(rule.getSourcePattern()),
                        trimToNull(rule.getSanitizerPattern()),
                        trimToNull(rule.getSourceCodePattern()),
                        "规则已使用结构化Schema");
            } catch (IllegalArgumentException e) {
                return Assessment.disabled(e.getMessage());
            }
        }

        DefaultSastRuleCatalog.Definition known = DefaultSastRuleCatalog.findKnownLegacyRule(rule);
        if (known != null) {
            return Assessment.migrated(
                    known.getMethodSinkPattern(),
                    known.getSourcePattern(),
                    known.getSanitizerPattern(),
                    known.getSourceCodePattern(),
                    "已识别内置旧规则并映射到结构化Schema");
        }

        String legacy = trimToNull(rule.getPattern());
        if (legacy == null) {
            return Assessment.disabled("旧规则 pattern 为空，无法迁移");
        }
        try {
            Pattern.compile(legacy);
        } catch (PatternSyntaxException e) {
            return Assessment.disabled("旧规则包含无效正则: " + e.getDescription());
        }
        if (looksLikeMethodSink(legacy)) {
            return Assessment.migrated(normalizeLegacyMethodSink(legacy),
                    trimToNull(rule.getSourcePattern()),
                    trimToNull(rule.getSanitizerPattern()),
                    trimToNull(rule.getSourceCodePattern()),
                    "旧 pattern 可明确解释为 Method.logicalId 正则");
        }
        return Assessment.manualAction(legacy,
                "旧 pattern 更像源码文本规则，已建议迁入 sourceCodePattern；补充 methodSinkPattern 后才能启用");
    }

    public void applyAssessment(SastRule rule, Assessment assessment) {
        if (rule == null || assessment == null) {
            return;
        }
        rule.setMethodSinkPattern(trimToNull(assessment.getMethodSinkPattern()));
        rule.setSourcePattern(trimToNull(assessment.getSourcePattern()));
        rule.setSanitizerPattern(trimToNull(assessment.getSanitizerPattern()));
        rule.setSourceCodePattern(trimToNull(assessment.getSourceCodePattern()));
        rule.setRuleSchemaVersion(DefaultSastRuleCatalog.SCHEMA_VERSION);
        if (StringUtils.hasText(rule.getMethodSinkPattern())) {
            rule.setPattern(rule.getMethodSinkPattern());
        }
    }

    private void normalizeStructuredFields(SastRule rule) {
        rule.setPattern(trimToNull(rule.getPattern()));
        rule.setMethodSinkPattern(trimToNull(rule.getMethodSinkPattern()));
        rule.setSourcePattern(trimToNull(rule.getSourcePattern()));
        rule.setSanitizerPattern(trimToNull(rule.getSanitizerPattern()));
        rule.setSourceCodePattern(trimToNull(rule.getSourceCodePattern()));
        // 库中 NULL（存量行新列）与显式 FALSE 统一为 FALSE；更新路径的「null=保留原值」
        // 在拷贝阶段处理（SastRuleServiceImpl#updateRule），此处只会看到最终值
        if (rule.getSourceRequired() == null) {
            rule.setSourceRequired(Boolean.FALSE);
        }
    }

    private boolean isJavaExecutableRule(SastRule rule) {
        String language = LanguageCodes.normalize(rule.getLanguage());
        return "all".equals(language) || LanguageCodes.isJavaFamily(language);
    }

    private boolean looksLikeMethodSink(String pattern) {
        String lower = pattern.toLowerCase(Locale.ROOT);
        if (lower.contains("select") || lower.contains("<script") || lower.contains("where")
                || lower.contains("insert ") || lower.contains("update ") || lower.contains("delete ")) {
            return false;
        }
        String readable = readableRegex(pattern);
        if (readable.matches(".*\\([^)]*\\)\\s*\\..*")) {
            return false;
        }
        return readable.matches(".*[A-Za-z_$][A-Za-z0-9_$]*(?:\\.[A-Za-z_$][A-Za-z0-9_$*]*)+.*");
    }

    private String normalizeLegacyMethodSink(String pattern) {
        String normalized = pattern.trim();
        int open = firstDescriptorOpenParenthesis(normalized);
        if (open > 0) {
            normalized = normalized.substring(0, open);
        }
        if (normalized.endsWith(".*") || normalized.endsWith("$")) {
            return normalized;
        }
        return normalized + ".*";
    }

    private int firstDescriptorOpenParenthesis(String pattern) {
        for (int i = 0; i < pattern.length(); i++) {
            if (pattern.charAt(i) != '(') {
                continue;
            }
            if (i > 0 && pattern.charAt(i - 1) == '\\') {
                continue;
            }
            if (i + 2 < pattern.length() && pattern.charAt(i + 1) == '?') {
                continue;
            }
            return i;
        }
        return -1;
    }

    private String readableRegex(String pattern) {
        return pattern
                .replace("\\.", ".")
                .replace("\\(", "(")
                .replace("\\)", ")");
    }

    private void validateOptionalRegex(String fieldName, String pattern) {
        if (StringUtils.hasText(pattern)) {
            validateRegex(fieldName, pattern);
        }
    }

    /**
     * Source / Sanitizer 会按换行 / 逗号拆成多段发给 worker，整段是合法正则不代表拆开后每段都是
     * （量词里的逗号不算分隔符，字符类里的算）。拆开后有非法正则的，保存时就报出来，
     * 而不是等 worker 加载规则时把这几段静默丢弃。
     */
    private void validatePatternList(String fieldName, String pattern) {
        if (!StringUtils.hasText(pattern)) {
            return;
        }
        List<String> parts = RulePatternLists.parse(pattern);
        for (int i = 0; i < parts.size(); i++) {
            try {
                Pattern.compile(parts.get(i));
            } catch (PatternSyntaxException e) {
                throw new IllegalArgumentException(fieldName + " 按换行/逗号拆分后第 " + (i + 1) + " 段不是合法正则: "
                        + parts.get(i) + " (" + e.getDescription() + ")；含分隔逗号的正则请改写，或使用 JSON 数组格式");
            }
        }
    }

    private void validateRegex(String fieldName, String pattern) {
        if (!StringUtils.hasText(pattern)) {
            return;
        }
        try {
            Pattern.compile(pattern.trim());
        } catch (PatternSyntaxException e) {
            throw new IllegalArgumentException(fieldName + " 包含无效正则: "
                    + pattern + " (" + e.getDescription() + ")");
        }
    }

    private String safeName(SastRule rule) {
        return StringUtils.hasText(rule.getRuleName()) ? rule.getRuleName().trim() : "unnamed";
    }

    private String trimToNull(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    public static final class Assessment {
        private final MigrationStatus status;
        private final String methodSinkPattern;
        private final String sourcePattern;
        private final String sanitizerPattern;
        private final String sourceCodePattern;
        private final String message;

        private Assessment(MigrationStatus status,
                           String methodSinkPattern,
                           String sourcePattern,
                           String sanitizerPattern,
                           String sourceCodePattern,
                           String message) {
            this.status = status;
            this.methodSinkPattern = methodSinkPattern;
            this.sourcePattern = sourcePattern;
            this.sanitizerPattern = sanitizerPattern;
            this.sourceCodePattern = sourceCodePattern;
            this.message = message;
        }

        public static Assessment migrated(String methodSinkPattern,
                                           String sourcePattern,
                                           String sanitizerPattern,
                                           String sourceCodePattern,
                                           String message) {
            return new Assessment(MigrationStatus.MIGRATED, methodSinkPattern, sourcePattern,
                    sanitizerPattern, sourceCodePattern, message);
        }

        public static Assessment manualAction(String sourceCodePattern, String message) {
            return new Assessment(MigrationStatus.MANUAL_ACTION, null, null, null, sourceCodePattern, message);
        }

        public static Assessment disabled(String message) {
            return new Assessment(MigrationStatus.DISABLED, null, null, null, null, message);
        }

        public MigrationStatus getStatus() {
            return status;
        }

        public String getMethodSinkPattern() {
            return methodSinkPattern;
        }

        public String getSourcePattern() {
            return sourcePattern;
        }

        public String getSanitizerPattern() {
            return sanitizerPattern;
        }

        public String getSourceCodePattern() {
            return sourceCodePattern;
        }

        public String getMessage() {
            return message;
        }
    }
}
