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
public class JavaDeepRulePackService {

    public static final String SCHEMA_VERSION = "java-deep-rule-pack/v1";
    public static final String OPTION_RULE_PACK = "rulePack";
    public static final String OPTION_DESCRIPTOR_MIGRATED = "descriptorMigrated";
    public static final String OPTION_LEGACY_DESCRIPTOR = "legacyDescriptorPattern";
    public static final String OPTION_EXPECTED_SINK_OWNER = "expectedSinkOwner";
    public static final String OPTION_EXPECTED_SINK_METHOD = "expectedSinkMethod";
    public static final String OPTION_EXPECTED_SINK_DESCRIPTOR = "expectedSinkDescriptor";
    public static final String OPTION_SINK_CONSTRUCTOR = "sinkConstructor";
    public static final String OPTION_SINK_ARGUMENT_INDICES = "sinkArgumentIndices";
    public static final String OPTION_SINK_RECEIVER = "sinkReceiver";
    public static final String OPTION_SINK_VARARG_START = "sinkVarargStart";
    public static final String OPTION_SECURITY_CONTEXT = "securityContext";
    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();

    private final SastRuleService sastRuleService;

    public JavaDeepRulePack buildEnabledRulePack() {
        List<SastRule> enabledRules = sastRuleService.getEnabledRules();
        List<JavaDeepRuleSpec> specs = new ArrayList<JavaDeepRuleSpec>();
        if (enabledRules != null) {
            for (SastRule rule : enabledRules) {
                if (!isJavaRule(rule)) {
                    continue;
                }
                JavaDeepRuleSpec spec = toRuleSpec(rule);
                if (spec != null) {
                    specs.add(spec);
                }
            }
        }
        return JavaDeepRulePack.builder()
                .schemaVersion(SCHEMA_VERSION)
                .source("sast_rules")
                .version(buildVersion(specs))
                .rules(specs)
                .build();
    }

    public JavaDeepRulePack buildPreviewRulePack(SastRule rule) {
        JavaDeepRuleSpec spec = isJavaRule(rule) ? toRuleSpec(rule) : null;
        List<JavaDeepRuleSpec> specs = spec != null
                ? Collections.singletonList(spec)
                : Collections.<JavaDeepRuleSpec>emptyList();
        return JavaDeepRulePack.builder()
                .schemaVersion(SCHEMA_VERSION)
                .source("preview")
                .version(buildVersion(specs))
                .rules(specs)
                .build();
    }

    private boolean isJavaRule(SastRule rule) {
        if (rule == null || !StringUtils.hasText(rule.getLanguage())) {
            return rule != null;
        }
        String language = rule.getLanguage().trim();
        return "all".equalsIgnoreCase(language) || LanguageCodes.isJavaFamily(language);
    }

    private JavaDeepRuleSpec toRuleSpec(SastRule rule) {
        String defaultSinkPattern = rule != null && StringUtils.hasText(rule.getMethodSinkPattern())
                ? rule.getMethodSinkPattern() : rule != null ? rule.getPattern() : null;
        if (rule == null || !StringUtils.hasText(defaultSinkPattern)) {
            return null;
        }
        Map<String, Object> options = new LinkedHashMap<String, Object>();
        if (rule.getCallChainLimit() != null && rule.getCallChainLimit().intValue() > 0) {
            options.put("callChainLimit", rule.getCallChainLimit());
        }
        options.putAll(parseOptions(rule.getJavaDeepOptionsJson()));
        List<String> sinkPatterns = parsePatternList(rule.getJavaDeepSinkPatterns());
        if (sinkPatterns.isEmpty()) {
            JavaDeepLegacyPatternAdapter.AdaptedPattern adapted =
                    JavaDeepLegacyPatternAdapter.adapt(defaultSinkPattern);
            if (adapted != null) {
                sinkPatterns = Collections.singletonList(adapted.getSourcePattern());
                options.put(OPTION_DESCRIPTOR_MIGRATED, true);
                options.put(OPTION_LEGACY_DESCRIPTOR, adapted.getOriginalPattern());
                options.put(OPTION_EXPECTED_SINK_OWNER, adapted.getOwner());
                options.put(OPTION_EXPECTED_SINK_METHOD, adapted.getMethod());
                options.put(OPTION_EXPECTED_SINK_DESCRIPTOR, adapted.getDescriptor());
                options.put(OPTION_SINK_CONSTRUCTOR, adapted.isConstructor());
            } else {
                sinkPatterns = Collections.singletonList(defaultSinkPattern.trim());
            }
        }
        if (sinkPatterns.isEmpty()) {
            return null;
        }
        return JavaDeepRuleSpec.builder()
                .ruleCode(buildRuleCode(rule))
                .name(rule.getRuleName())
                .description(rule.getRuleDescription())
                .severity(rule.getSeverity())
                .type(rule.getRuleType())
                .kind("SINK_TAINT")
                .version("1")
                .sourceKinds(defaultSourceKinds(rule.getRuleType()))
                .sourcePatterns(configuredOrStructuredPatterns(
                        rule.getJavaDeepSourcePatterns(), rule.getSourcePattern(),
                        defaultSourcePatterns(rule.getRuleType())))
                .sinkPatterns(sinkPatterns)
                .sanitizerPatterns(configuredOrStructuredPatterns(
                        rule.getJavaDeepSanitizerPatterns(), rule.getSanitizerPattern(),
                        defaultSanitizerPatterns(rule.getRuleType())))
                .options(options)
                .build();
    }

    private String buildRuleCode(SastRule rule) {
        if (rule.getId() != null) {
            return "sast:" + rule.getId();
        }
        String name = StringUtils.hasText(rule.getRuleName()) ? rule.getRuleName().trim() : "unnamed";
        return "sast:" + name.replaceAll("[^A-Za-z0-9._-]", "_");
    }

    private List<String> defaultSourceKinds(String ruleType) {
        String normalized = ruleType == null ? "" : ruleType.trim().toLowerCase();
        if ("csrf".equals(normalized) || normalized.contains("auth")) {
            return Collections.<String>emptyList();
        }
        return Collections.singletonList("web.request");
    }

    private List<String> defaultSourcePatterns(String ruleType) {
        String normalized = ruleType == null ? "" : ruleType.trim().toLowerCase();
        if ("csrf".equals(normalized) || normalized.contains("auth")) {
            return Collections.<String>emptyList();
        }
        List<String> patterns = new ArrayList<String>();
        patterns.add("\\.getParameter\\s*\\(");
        patterns.add("\\.getHeader\\s*\\(");
        patterns.add("\\.getInputStream\\s*\\(");
        patterns.add("\\.getReader\\s*\\(");
        patterns.add("@RequestParam\\b");
        patterns.add("@RequestBody\\b");
        patterns.add("@PathVariable\\b");
        patterns.add("@RequestHeader\\b");
        patterns.add("@CookieValue\\b");
        patterns.add("@RequestPart\\b");
        patterns.add("@MatrixVariable\\b");
        patterns.add("@ModelAttribute\\b");
        // JAX-RS / Servlet 注解入口（TODO-175）
        patterns.add("@QueryParam\\b");
        patterns.add("@FormParam\\b");
        patterns.add("@HeaderParam\\b");
        patterns.add("@CookieParam\\b");
        patterns.add("@PathParam\\b");
        patterns.add("@BeanParam\\b");
        patterns.add("@WebServlet\\b");
        patterns.add("@WebFilter\\b");
        // JFinal / Vert.x 读取方法（J04-1；@Mapping/@Param 与 MapStruct/MyBatis 同名，走文件级 Solon 判定不进默认表）
        patterns.add("\\.getPara\\s*\\(");
        patterns.add("\\.getParaMap\\s*\\(");
        patterns.add("\\.getParaValues\\s*\\(");
        patterns.add("\\.getParam\\s*\\(");
        patterns.add("\\.getFormAttribute\\s*\\(");
        return patterns;
    }

    private List<String> defaultSanitizerPatterns(String ruleType) {
        List<String> patterns = new ArrayList<String>();
        patterns.add("escapeHtml");
        patterns.add("StringEscapeUtils");
        patterns.add("URLEncoder\\.encode");
        patterns.add("HtmlUtils\\.htmlEscape");
        String normalized = ruleType == null ? "" : ruleType.trim().toLowerCase();
        if (normalized.contains("sql") || normalized.contains("injection")) {
            patterns.add("PreparedStatement");
            patterns.add("setString\\s*\\(");
        }
        return patterns;
    }

    /**
     * The rule menu stores the common Source/Sanitizer expressions in the
     * structured fields.  JavaDeep has optional dedicated fields, so use the
     * common expression before falling back to broad engine defaults.  This is
     * particularly important for path traversal: normalize/canonical-path
     * checks must reach the worker or safe reads are reported as candidates.
     */
    private List<String> configuredOrStructuredPatterns(String javaDeepRaw,
                                                         String structuredRaw,
                                                         List<String> fallback) {
        List<String> configured = parsePatternList(javaDeepRaw);
        if (!configured.isEmpty()) {
            return configured;
        }
        List<String> structured = parsePatternList(structuredRaw);
        return !structured.isEmpty() ? structured : fallback;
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
                // Fall through to line/comma parsing so operators can paste simple text.
            }
        }
        String[] parts = trimmed.split("[\\r\\n,]+");
        for (String part : parts) {
            addPattern(result, part);
        }
        return result;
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

    private void addPattern(List<String> result, String value) {
        if (!StringUtils.hasText(value)) {
            return;
        }
        result.add(value.trim());
    }

    private String buildVersion(List<JavaDeepRuleSpec> specs) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            if (specs != null) {
                for (JavaDeepRuleSpec spec : specs) {
                    update(digest, spec.getRuleCode());
                    update(digest, spec.getName());
                    update(digest, spec.getSeverity());
                    update(digest, spec.getType());
                    update(digest, spec.getKind());
                    if (spec.getSourcePatterns() != null) {
                        for (String pattern : spec.getSourcePatterns()) {
                            update(digest, pattern);
                        }
                    }
                    if (spec.getSinkPatterns() != null) {
                        for (String pattern : spec.getSinkPatterns()) {
                            update(digest, pattern);
                        }
                    }
                    if (spec.getSanitizerPatterns() != null) {
                        for (String pattern : spec.getSanitizerPatterns()) {
                            update(digest, pattern);
                        }
                    }
                    if (spec.getOptions() != null) {
                        for (Map.Entry<String, Object> option :
                                new TreeMap<String, Object>(spec.getOptions()).entrySet()) {
                            update(digest, option.getKey());
                            update(digest, String.valueOf(option.getValue()));
                        }
                    }
                }
            }
            byte[] hash = digest.digest();
            StringBuilder sb = new StringBuilder("sast-rules-");
            for (int i = 0; i < Math.min(8, hash.length); i++) {
                sb.append(String.format("%02x", hash[i] & 0xff));
            }
            return sb.toString();
        } catch (Exception e) {
            return "sast-rules-unknown";
        }
    }

    private void update(MessageDigest digest, String value) {
        if (value != null) {
            digest.update(value.getBytes(StandardCharsets.UTF_8));
        }
        digest.update((byte) 0);
    }
}
