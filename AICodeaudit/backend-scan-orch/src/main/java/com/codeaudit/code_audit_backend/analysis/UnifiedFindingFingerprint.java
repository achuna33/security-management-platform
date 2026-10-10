package com.codeaudit.code_audit_backend.analysis;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Builds the cross-engine finding identity used by persistence and evidence
 * deduplication.
 *
 * <p>The old implementation used only the first non-empty value of
 * {@code type/rule/title} and one location token per evidence step.  That made
 * two independent sinks in one method indistinguishable (for example a SQL
 * query and a process launch on the same line), so whichever row was handled
 * first silently won.  The v2 identity keeps the stable semantic path while
 * retaining the sink/effect, variable and rule dimensions needed to keep those
 * rows separate.  Source line numbers are deliberately a fallback: generated
 * findings can move without becoming a new finding when a logical method/sink
 * id is present, while sparse model findings at different lines remain
 * distinct.</p>
 */
public final class UnifiedFindingFingerprint {

    private static final String VERSION = "unified-finding/v2";
    private static final int MAX_DESCRIPTION_TOKENS = 12;
    private static final Pattern OPERATION_TOKEN = Pattern.compile(
            "(?i)([a-z_$][a-z0-9_$]*(?:\\.[a-z_$][a-z0-9_$]*){1,5})"
                    + "|\\b(exec|start|query|update|insert|delete|select|read|write|upload|include|require|render|eval|load|deserialize|unserialize|request|url|http|sql|shell|command|path|file|template|expression)\\b");
    private static final Set<String> VOLATILE_ATTRIBUTE_KEYS = immutableSet(
            "line", "sequence", "index", "order", "taintstate", "state",
            "legacyheuristic", "sourceprovenance", "inferredfromentry");

    private UnifiedFindingFingerprint() {
    }

    public static String compute(UnifiedFinding finding) {
        if (finding == null) {
            throw new IllegalArgumentException("finding must not be null");
        }
        StringBuilder input = new StringBuilder(VERSION);
        // Keep type and ruleCode as separate dimensions.  A rule code is often
        // the only distinction between two findings that share a generic type.
        appendField(input, "type", normalize(firstNonBlank(
                finding.getType(), finding.getTitle())));
        appendField(input, "rule", normalize(firstNonBlank(
                finding.getRuleCode(), finding.getType(), finding.getTitle())));
        appendField(input, "effect", effectCategory(finding));
        appendField(input, "pattern", stablePattern(finding.getRulePattern()));

        List<EvidenceStep> evidence = finding.getEvidence() == null
                ? new ArrayList<EvidenceStep>()
                : new ArrayList<EvidenceStep>(finding.getEvidence());
        // Evidence order is presentation data, not identity.  Sorting by the
        // semantic token makes a repeated finding dedupe when a model changes
        // the order of source/transform/sink steps between rounds.
        evidence.sort(Comparator.comparing(UnifiedFindingFingerprint::semanticStepKey)
                .thenComparingInt(UnifiedFindingFingerprint::sequence));
        boolean stableStep = false;
        for (EvidenceStep step : evidence) {
            if (step == null) {
                continue;
            }
            String logicalId = normalize(step.getLogicalId());
            String signature = normalize(step.getMethodSignature());
            String method = normalize(step.getMethodName());
            String variable = normalize(step.getVariable());
            String file = normalize(step.getFile());
            stableStep = stableStep || !isBlank(logicalId) || !isBlank(signature)
                    || !isBlank(method) || !isBlank(variable);

            appendField(input, "step.role", normalize(step.getRole()));
            appendField(input, "step.kind", normalize(step.getKind()));
            appendField(input, "step.id", logicalId);
            appendField(input, "step.signature", signature);
            appendField(input, "step.method", method);
            appendField(input, "step.variable", variable);
            appendField(input, "step.file", file);

            // A line is useful when the model supplied only a sparse location;
            // for a stable logical method/sink id it would make harmless line
            // movement create duplicates, so omit it in that case.
            if (shouldIncludeLine(step, logicalId, signature, method, variable)) {
                appendField(input, "step.line", step.getLine());
            }
            appendField(input, "step.effect", effectCategory(step, finding));
            String sinkDescriptor = sinkDescriptor(step);
            appendField(input, "step.sink", sinkDescriptor);
            if (!hasStructuredIdentity(step)) {
                // Last-resort sparse evidence: retain distinct sinks instead of
                // collapsing every prose-only row at one location.  Structured
                // rows intentionally avoid the prose so wording changes do not
                // change a finding's identity.
                appendField(input, "step.description", descriptionFallback(step.getDescription()));
            }
        }
        if (evidence.isEmpty()) {
            appendField(input, "location.file", normalize(finding.getFile()));
            appendField(input, "location.method", normalize(finding.getMethodName()));
            appendField(input, "location.line", finding.getLine());
        } else {
            // If evidence was present but entirely prose-only, retain the
            // primary location as a second anchor.  This also keeps two rows at
            // different lines apart when the model did not provide a callable.
            appendField(input, "location.file", normalize(finding.getFile()));
            appendField(input, "location.method", normalize(finding.getMethodName()));
            if (!stableStep) {
                appendField(input, "location.line", finding.getLine());
            }
        }
        return sha256(input.toString());
    }

    private static boolean shouldIncludeLine(EvidenceStep step,
                                             String logicalId,
                                             String signature,
                                             String method,
                                             String variable) {
        if (step == null || step.getLine() == null) {
            return false;
        }
        if (isBlank(logicalId) && isBlank(signature) && isBlank(method) && isBlank(variable)) {
            return true;
        }
        // A generic analysis step has no stable sink identity; its line is the
        // only reliable discriminator.  Concrete source/sink steps normally
        // carry a logical id or signature and remain line-stable.
        String role = normalize(step.getRole());
        String kind = normalize(step.getKind());
        return "analysis".equals(role) && !containsSinkWord(kind, role);
    }

    private static boolean hasStructuredIdentity(EvidenceStep step) {
        return step != null && (!isBlank(step.getLogicalId()) || !isBlank(step.getMethodSignature())
                || !isBlank(step.getMethodName()) || !isBlank(step.getVariable())
                || !isBlank(step.getFile()) || step.getLine() != null);
    }

    private static String semanticStepKey(EvidenceStep step) {
        if (step == null) {
            return "";
        }
        StringBuilder key = new StringBuilder();
        appendField(key, "role", normalize(step.getRole()));
        appendField(key, "kind", normalize(step.getKind()));
        appendField(key, "id", normalize(step.getLogicalId()));
        appendField(key, "sig", normalize(step.getMethodSignature()));
        appendField(key, "method", normalize(step.getMethodName()));
        appendField(key, "variable", normalize(step.getVariable()));
        appendField(key, "file", normalize(step.getFile()));
        // Do not sort by free-form prose: a wording change must not reorder
        // otherwise identical source/sink rows and alter the final digest.
        appendField(key, "sink", sinkDescriptor(step));
        return key.toString();
    }

    private static String sinkDescriptor(EvidenceStep step) {
        if (step == null) {
            return "";
        }
        StringBuilder descriptor = new StringBuilder();
        Map<String, Object> attributes = step.getAttributes();
        if (attributes != null && !attributes.isEmpty()) {
            List<String> keys = new ArrayList<String>();
            for (String key : attributes.keySet()) {
                if (key != null && !VOLATILE_ATTRIBUTE_KEYS.contains(normalizeKey(key))) {
                    keys.add(key);
                }
            }
            keys.sort(Comparator.comparing(UnifiedFindingFingerprint::normalizeKey));
            for (String key : keys) {
                Object value = attributes.get(key);
                if (value == null) {
                    continue;
                }
                appendField(descriptor, "attr." + normalizeKey(key), stableValue(value));
            }
        }
        // Natural-language source/transform descriptions are intentionally not
        // part of identity.  Only extract operation tokens from an actual sink
        // row; otherwise a harmless wording change in a source step would make
        // the same finding look new.
        if (isSinkStep(step)) {
            String operation = operationTokens(step.getDescription());
            if (!isBlank(operation)) {
                appendField(descriptor, "ops", operation);
            }
        }
        return descriptor.toString();
    }

    private static String effectCategory(UnifiedFinding finding) {
        if (finding == null) {
            return "";
        }
        StringBuilder source = new StringBuilder();
        source.append(' ').append(defaultText(finding.getType(), ""));
        source.append(' ').append(defaultText(finding.getRuleCode(), ""));
        source.append(' ').append(defaultText(finding.getRulePattern(), ""));
        if (finding.getEvidence() != null) {
            for (EvidenceStep step : finding.getEvidence()) {
                if (step != null && (isSinkStep(step) || finding.getEvidence().size() == 1)) {
                    source.append(' ').append(defaultText(step.getKind(), ""));
                    source.append(' ').append(defaultText(step.getRole(), ""));
                    source.append(' ').append(stableAttributes(step.getAttributes()));
                    source.append(' ').append(operationTokens(step.getDescription()));
                }
            }
        }
        return effectCategory(source.toString());
    }

    private static String effectCategory(EvidenceStep step, UnifiedFinding finding) {
        StringBuilder source = new StringBuilder();
        if (step != null) {
            source.append(defaultText(step.getKind(), "")).append(' ')
                    .append(defaultText(step.getRole(), ""));
            source.append(' ').append(stableAttributes(step.getAttributes()));
            if (isSinkStep(step)) {
                source.append(' ').append(operationTokens(step.getDescription()));
            }
        }
        if (finding != null) {
            source.append(' ').append(defaultText(finding.getType(), ""))
                    .append(' ').append(defaultText(finding.getRuleCode(), ""))
                    .append(' ').append(defaultText(finding.getRulePattern(), ""));
        }
        return effectCategory(source.toString());
    }

    private static String effectCategory(String source) {
        String value = normalize(source);
        if (containsAny(value, "sql", "jdbc", "query", "select", "insert", "update", "delete", "mybatis", "database")) {
            return "sql";
        }
        if (containsAny(value, "command", "shell", "exec", "processbuilder", "runtime.exec", "powershell", "subprocess")) {
            return "command";
        }
        if (containsAny(value, "template", "expression", "spel", "ognl", "freemarker", "thymeleaf", "render", "eval")) {
            return "template-expression";
        }
        if (containsAny(value, "deserialize", "unserialize", "objectinputstream", "pickle", "yaml", "hessian", "gadget")) {
            return "deserialization";
        }
        if (containsAny(value, "ssrf", "http", "url", "request", "socket", "redirect")) {
            return "network";
        }
        if (containsAny(value, "path", "file", "upload", "archive", "zip", "include", "require", "read", "write")) {
            return "file";
        }
        if (containsAny(value, "xss", "html", "script", "dom")) {
            return "xss";
        }
        if (containsAny(value, "auth", "access", "idor", "privilege", "permission", "scope")) {
            return "authorization";
        }
        if (containsAny(value, "reflection", "classload", "plugin", "dynamic")) {
            return "classloading";
        }
        // Type/rule/location fields already carry the fallback identity.  Do
        // not return arbitrary prose here: an unknown effect category must not
        // make a harmless description edit create a new fingerprint.
        return "other";
    }

    private static String descriptionFallback(String description) {
        if (!isBlank(description)) {
            String tokens = operationTokens(description);
            if (!isBlank(tokens)) {
                return tokens;
            }
            // This branch is used only when no structured identity exists.  A
            // digest avoids storing arbitrary prose in the fingerprint while
            // still preventing two different prose-only sinks from collapsing.
            return sha256(normalize(description));
        }
        return "";
    }

    private static String operationTokens(String description) {
        if (isBlank(description)) {
            return "";
        }
        Matcher matcher = OPERATION_TOKEN.matcher(description);
        Set<String> seen = new HashSet<String>();
        List<String> tokens = new ArrayList<String>();
        while (matcher.find() && tokens.size() < MAX_DESCRIPTION_TOKENS) {
            String token = matcher.group(1) != null ? matcher.group(1) : matcher.group(2);
            token = normalize(token);
            if (!isBlank(token) && seen.add(token)) {
                tokens.add(token);
            }
        }
        java.util.Collections.sort(tokens);
        StringBuilder result = new StringBuilder();
        for (String token : tokens) {
            if (result.length() > 0) {
                result.append(',');
            }
            result.append(token);
        }
        return result.toString();
    }

    private static String stablePattern(String pattern) {
        if (isBlank(pattern)) {
            return "";
        }
        return normalize(pattern).replaceAll("\\s+", "");
    }

    private static boolean isSinkStep(EvidenceStep step) {
        if (step == null) {
            return false;
        }
        String role = normalize(step.getRole());
        String kind = normalize(step.getKind());
        return containsSinkWord(role, kind);
    }

    private static boolean containsSinkWord(String first, String second) {
        String value = normalize(first + " " + second);
        return value.contains("sink") || value.contains("danger") || value.contains("effect")
                || value.contains("taint_break") || value.contains("sanitizer");
    }

    private static boolean containsAny(String value, String... terms) {
        if (value == null || terms == null) {
            return false;
        }
        for (String term : terms) {
            if (term != null && value.contains(term)) {
                return true;
            }
        }
        return false;
    }

    private static String stableValue(Object value) {
        if (value == null) {
            return "";
        }
        return normalize(String.valueOf(value)).replaceAll("\\s+", " ");
    }

    private static String stableAttributes(Map<String, Object> attributes) {
        if (attributes == null || attributes.isEmpty()) {
            return "";
        }
        List<String> keys = new ArrayList<String>();
        for (String key : attributes.keySet()) {
            if (key != null && !VOLATILE_ATTRIBUTE_KEYS.contains(normalizeKey(key))) {
                keys.add(key);
            }
        }
        keys.sort(Comparator.comparing(UnifiedFindingFingerprint::normalizeKey));
        StringBuilder result = new StringBuilder();
        for (String key : keys) {
            Object value = attributes.get(key);
            if (value == null) {
                continue;
            }
            if (result.length() > 0) {
                result.append('|');
            }
            result.append(normalizeKey(key)).append('=').append(stableValue(value));
        }
        return result.toString();
    }

    private static String normalizeKey(String value) {
        return normalize(value).replaceAll("[^a-z0-9]+", "");
    }

    private static boolean isBlank(String value) {
        return value == null || value.trim().isEmpty();
    }

    private static String defaultText(String value, String fallback) {
        return isBlank(value) ? fallback : value;
    }

    private static Set<String> immutableSet(String... values) {
        Set<String> result = new HashSet<String>();
        if (values != null) {
            for (String value : values) {
                result.add(normalizeKey(value));
            }
        }
        return java.util.Collections.unmodifiableSet(result);
    }

    private static int sequence(EvidenceStep step) {
        return step != null && step.getSequence() != null ? step.getSequence().intValue() : Integer.MAX_VALUE;
    }

    private static String firstNonBlank(String... values) {
        if (values == null) {
            return "";
        }
        for (String value : values) {
            if (value != null && !value.trim().isEmpty()) {
                return value;
            }
        }
        return "";
    }

    private static String normalize(String value) {
        return value == null ? "" : value.trim().replace('\\', '/').toLowerCase(Locale.ROOT);
    }

    private static void appendField(StringBuilder target, String field, Object value) {
        String text = value == null ? "" : String.valueOf(value);
        text = normalize(text);
        target.append(field == null ? "" : field).append('=').append(text.length()).append(':').append(text).append(';');
    }

    /**
     * Storage columns cap fingerprints at 512 chars.  Model-supplied findingKey
     * values are unbounded prose; fold oversized keys to a stable digest
     * instead of failing the whole persistence batch.
     */
    public static String foldToStorageLimit(String fingerprint) {
        if (fingerprint == null || fingerprint.length() <= 511) {
            return fingerprint;
        }
        return "fk-" + sha256(fingerprint);
    }

    private static String sha256(String value) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] bytes = digest.digest(value.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(bytes.length * 2);
            for (byte item : bytes) {
                hex.append(String.format("%02x", item & 0xff));
            }
            return hex.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is unavailable", e);
        }
    }
}
