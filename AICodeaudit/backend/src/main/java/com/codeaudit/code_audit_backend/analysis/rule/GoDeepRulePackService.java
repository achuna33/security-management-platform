package com.codeaudit.code_audit_backend.analysis.rule;

import com.codeaudit.code_audit_backend.analysis.LanguageCodes;
import com.codeaudit.code_audit_backend.entity.SastRule;
import com.codeaudit.code_audit_backend.service.SastRuleService;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

@Service
@RequiredArgsConstructor
public class GoDeepRulePackService {

    public static final String SCHEMA_VERSION = "go-deep-rule-pack/v1";
    public static final String OPTION_RULE_PACK = "rulePack";
    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();
    private final SastRuleService sastRuleService;

    public GoDeepRulePack buildEnabledRulePack() {
        return buildPack(sastRuleService.getEnabledRulesForLanguage("go"), "sast_rules");
    }

    private GoDeepRulePack buildPack(List<SastRule> rules, String source) {
        List<GoDeepRuleSpec> specs = new ArrayList<GoDeepRuleSpec>();
        if (rules != null) {
            for (SastRule rule : rules) {
                GoDeepRuleSpec spec = toSpec(rule);
                if (spec != null) {
                    specs.add(spec);
                }
            }
        }
        return GoDeepRulePack.builder()
                .schemaVersion(SCHEMA_VERSION)
                .source(source)
                .version(buildVersion(specs))
                .rules(specs)
                .build();
    }

    private GoDeepRuleSpec toSpec(SastRule rule) {
        if (rule == null || !isGoRule(rule)) {
            return null;
        }
        String key = StringUtils.hasText(rule.getPattern()) ? rule.getPattern().trim() : null;
        if (!StringUtils.hasText(key)) {
            return null;
        }
        List<String> sourcePatterns = configuredOrDefault(
                rule.getSourcePattern(), defaultSourcePatterns(key, rule.getRuleType()));
        List<String> sinkPatterns = configuredOrDefault(
                rule.getMethodSinkPattern(), defaultSinkPatterns(key, rule.getRuleType()));
        if (sinkPatterns.isEmpty()) {
            sinkPatterns.add(key);
        }
        List<String> sanitizerPatterns = configuredOrDefault(
                rule.getSanitizerPattern(), defaultSanitizerPatterns(key, rule.getRuleType()));
        Map<String, Object> options = new LinkedHashMap<String, Object>();
        if (rule.getCallChainLimit() != null && rule.getCallChainLimit().intValue() > 0) {
            options.put("callChainLimit", rule.getCallChainLimit());
        }
        options.putAll(parseOptions(rule.getJavaDeepOptionsJson()));
        return GoDeepRuleSpec.builder()
                .ruleCode(key)
                .name(rule.getRuleName())
                .description(rule.getRuleDescription())
                .severity(rule.getSeverity())
                .type(rule.getRuleType())
                .kind("SINK_TAINT")
                .version("1")
                .sourceKinds(Collections.singletonList("web.request"))
                .sourcePatterns(sourcePatterns)
                .sinkPatterns(sinkPatterns)
                .sanitizerPatterns(sanitizerPatterns)
                .options(options)
                .build();
    }

    private boolean isGoRule(SastRule rule) {
        String language = rule != null ? rule.getLanguage() : null;
        return "all".equalsIgnoreCase(language) || LanguageCodes.isGo(language);
    }

    private List<String> defaultSourcePatterns(String key, String type) {
        String normalized = (key + " " + (type == null ? "" : type)).toLowerCase();
        if (normalized.contains("jwt") || normalized.contains("auth")) {
            return Collections.<String>emptyList();
        }
        List<String> patterns = new ArrayList<String>();
        patterns.add("\\.URL\\.Query\\(\\)\\.Get\\s*\\(");
        patterns.add("\\.FormValue\\s*\\(");
        patterns.add("\\.PostFormValue\\s*\\(");
        patterns.add("\\.PathValue\\s*\\(");
        patterns.add("\\.URL\\.Query\\(\\)");
        patterns.add("\\.Header\\.Get\\s*\\(");
        patterns.add("\\.Cookie\\s*\\(");
        patterns.add("\\.Query\\s*\\(");
        patterns.add("\\.DefaultQuery\\s*\\(");
        patterns.add("\\.QueryParam\\s*\\(");
        patterns.add("\\.Param\\s*\\(");
        patterns.add("\\.Params\\s*\\(");
        patterns.add("\\.FormFile\\s*\\(");
        patterns.add("\\.ShouldBind\\w*\\s*\\(");
        patterns.add("\\.Bind\\w*\\s*\\(");
        patterns.add("\\.BodyParser\\s*\\(");
        patterns.add("r\\.Body");
        patterns.add("os\\.Getenv\\s*\\(");
        return patterns;
    }

    private List<String> defaultSinkPatterns(String key, String type) {
        List<String> patterns = new ArrayList<String>();
        String normalized = (key + " " + (type == null ? "" : type)).toLowerCase();
        if (normalized.contains("sql")) {
            patterns.add("(?s)\\.(Query|QueryContext|QueryRow|QueryRowContext|Exec|ExecContext)\\s*\\(");
            patterns.add("(?s)\\b(db|tx|conn)\\.(Query|QueryContext|QueryRow|QueryRowContext|Exec|ExecContext)\\s*\\(");
        } else if (normalized.contains("command")) {
            patterns.add("\\bexec\\.(Command|CommandContext)\\s*\\(");
        } else if (normalized.contains("path")) {
            patterns.add("\\bos\\.(ReadFile|WriteFile|Open|OpenFile|Create|Stat|Lstat)\\s*\\(");
            patterns.add("\\bhttp\\.ServeFile\\s*\\(");
        } else if (normalized.contains("ssrf")) {
            patterns.add("\\bhttp\\.(Get|Post|PostForm|NewRequest|NewRequestWithContext)\\s*\\(");
            patterns.add("\\bclient\\.Do\\s*\\(");
        } else {
            patterns.add(key);
        }
        return patterns;
    }

    private List<String> defaultSanitizerPatterns(String key, String type) {
        String normalized = (key + " " + (type == null ? "" : type)).toLowerCase();
        List<String> patterns = new ArrayList<String>();
        if (normalized.contains("path")) {
            patterns.add("\\b(validate|verify|allow|check)\\w*(Path|File|Filename)\\w*\\s*\\(");
            patterns.add("\\b(Path|File|Filename)\\w*(Allowed|Allowlisted|WithinRoot|Safe)\\w*\\s*\\(");
        } else if (normalized.contains("ssrf")) {
            patterns.add("\\b(validate|verify|allow|check)\\w*(URL|Url|Host|IP|Ip)\\w*\\s*\\(");
            patterns.add("\\b(URL|Url|Host|IP|Ip)\\w*(Allowed|Allowlisted|Public|Safe)\\w*\\s*\\(");
        } else if (normalized.contains("command")) {
            patterns.add("\\b(validate|verify|allow|check)\\w*(Command|Arg|Argument)\\w*\\s*\\(");
            patterns.add("\\b(Command|Arg|Argument)\\w*(Allowed|Allowlisted|Safe)\\w*\\s*\\(");
        }
        return patterns;
    }

    private List<String> configuredOrDefault(String raw, List<String> fallback) {
        List<String> configured = parsePatternList(raw);
        return configured.isEmpty() ? fallback : configured;
    }

    private List<String> parsePatternList(String raw) {
        List<String> result = new ArrayList<String>();
        if (!StringUtils.hasText(raw)) {
            return result;
        }
        String trimmed = raw.trim();
        if (trimmed.startsWith("[")) {
            try {
                JsonNode node = OBJECT_MAPPER.readTree(trimmed);
                if (node != null && node.isArray()) {
                    for (JsonNode item : node) {
                        addPattern(result, item != null && !item.isNull() ? item.asText() : null);
                    }
                    return result;
                }
            } catch (Exception ignored) {
                // Fall through to line/comma parsing for operator-entered text.
            }
        }
        String[] parts = trimmed.split("[\\r\\n,]+");
        for (String part : parts) {
            addPattern(result, part);
        }
        return result;
    }

    private void addPattern(List<String> result, String value) {
        if (StringUtils.hasText(value)) {
            result.add(value.trim());
        }
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> parseOptions(String raw) {
        if (!StringUtils.hasText(raw)) {
            return Collections.<String, Object>emptyMap();
        }
        try {
            JsonNode node = OBJECT_MAPPER.readTree(raw.trim());
            if (node == null || !node.isObject()) {
                return Collections.<String, Object>emptyMap();
            }
            return OBJECT_MAPPER.convertValue(node, Map.class);
        } catch (Exception ignored) {
            return Collections.<String, Object>emptyMap();
        }
    }

    private String buildVersion(List<GoDeepRuleSpec> specs) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            if (specs != null) {
                for (GoDeepRuleSpec spec : specs) {
                    update(digest, spec.getRuleCode());
                    update(digest, spec.getName());
                    update(digest, spec.getSeverity());
                    update(digest, spec.getType());
                    update(digest, String.valueOf(spec.getOptions()));
                    updateAll(digest, spec.getSourcePatterns());
                    updateAll(digest, spec.getSinkPatterns());
                    updateAll(digest, spec.getSanitizerPatterns());
                }
            }
            byte[] hash = digest.digest();
            StringBuilder result = new StringBuilder("go-sast-rules-");
            for (int i = 0; i < Math.min(8, hash.length); i++) {
                result.append(String.format("%02x", hash[i] & 0xff));
            }
            return result.toString();
        } catch (Exception e) {
            return "go-sast-rules-unknown";
        }
    }

    private void updateAll(MessageDigest digest, List<String> values) {
        if (values != null) {
            for (String value : values) {
                update(digest, value);
            }
        }
    }

    private void update(MessageDigest digest, String value) {
        if (value != null) {
            digest.update(value.getBytes(StandardCharsets.UTF_8));
        }
        digest.update((byte) 0);
    }
}
