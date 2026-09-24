package com.codeaudit.code_audit_backend.analysis.aimem;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.common.security.HttpRequestSanitizer;
import com.codeaudit.code_audit_backend.analysis.EvidenceStep;
import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

public final class AiMemFindingParser {

    private static final int MAX_EVIDENCE_STEPS = 32;
    private static final int MAX_STRUCTURED_ROWS = 32;
    private static final int MAX_MAP_FIELDS = 64;

    private AiMemFindingParser() {
    }

    static List<UnifiedFinding> parse(String raw, int maxFindings) {
        JSONArray array = extractArray(raw);
        if (array == null || array.isEmpty()) {
            return Collections.emptyList();
        }
        List<UnifiedFinding> findings = new ArrayList<UnifiedFinding>();
        int limit = Math.max(1, maxFindings);
        for (int i = 0; i < array.size() && findings.size() < limit; i++) {
            // Fastjson's getJSONObject(index) throws for a scalar string.  Treat
            // every non-object as an invalid finding instead of leaking a parser
            // exception to the tool loop.
            JSONObject item = asObject(array.get(i));
            if (item == null) {
                continue;
            }
            UnifiedFinding finding = toFinding(item);
            if (finding != null) {
                findings.add(finding);
            }
        }
        return findings;
    }

    /**
     * Parse the strict handoff used by the AI skill engine.  The permissive
     * {@link #parse(String, int)} method remains available for legacy engine
     * payloads, while submit_findings/one-shot AI output must satisfy the Web
     * display contract before it can be persisted.
     */
    public static List<UnifiedFinding> parseStrict(String raw, int maxFindings) {
        return parseStrict(raw, maxFindings, true);
    }

    /**
     * Parse the envelope and strict finding rows while allowing the caller to
     * apply a context-specific policy to auditSummary (the bounded one-shot
     * path downgrades an overclaimed COMPLETE summary to PARTIAL).
     */
    static List<UnifiedFinding> parseStrict(String raw, int maxFindings, boolean validateSummary) {
        StrictEnvelope envelope = extractStrictEnvelope(raw);
        JSONArray array = envelope.findings;
        if (validateSummary && envelope.auditSummary != null) {
            String summaryError = AuditSummaryValidator.validate(envelope.auditSummary);
            if (summaryError != null) {
                throw new IllegalArgumentException(summaryError);
            }
        }
        if (array == null || array.isEmpty()) {
            return Collections.emptyList();
        }
        for (int i = 0; i < array.size(); i++) {
            JSONObject item = asObject(array.get(i));
            String error = validateContract(item, i);
            if (error != null) {
                throw new IllegalArgumentException(error);
            }
        }
        List<UnifiedFinding> findings = parse(raw, maxFindings);
        if (findings.size() != array.size()) {
            throw new IllegalArgumentException("finding contract contains invalid entries (valid "
                    + findings.size() + "/" + array.size() + ")");
        }
        return findings;
    }

    /** Return the optional coverage summary for the platform Web handoff. */
    public static Map<String, Object> extractAuditSummary(String raw) {
        try {
            return AuditSummaryValidator.copy(extractStrictEnvelope(raw).auditSummary);
        } catch (IllegalArgumentException ignored) {
            return null;
        }
    }

    private static StrictEnvelope extractStrictEnvelope(String raw) {
        if (!StringUtils.hasText(raw)) {
            throw new IllegalArgumentException("findings payload must be a JSON object");
        }
        String text = stripFence(raw.trim());
        try {
            Object parsed = JSON.parse(text);
            if (!(parsed instanceof JSONObject)) {
                throw new IllegalArgumentException("findings payload must be an object containing findings");
            }
            JSONObject object = (JSONObject) parsed;
            for (String key : object.keySet()) {
                if (!"findings".equals(key) && !"auditSummary".equals(key)) {
                    throw new IllegalArgumentException("findings payload may contain only findings and auditSummary");
                }
            }
            if (!object.containsKey("findings")) {
                throw new IllegalArgumentException("findings payload must contain findings");
            }
            if (object.containsKey("auditSummary") && object.get("auditSummary") == null) {
                throw new IllegalArgumentException("auditSummary must be an object when present");
            }
            JSONArray findings = object.getJSONArray("findings");
            if (findings == null) {
                throw new IllegalArgumentException("findings must be an array");
            }
            return new StrictEnvelope(findings, object.get("auditSummary"));
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalArgumentException("findings payload is not valid JSON", e);
        }
    }

    private static final class StrictEnvelope {
        private final JSONArray findings;
        private final Object auditSummary;

        private StrictEnvelope(JSONArray findings, Object auditSummary) {
            this.findings = findings;
            this.auditSummary = auditSummary;
        }
    }

    private static String validateContract(JSONObject item, int index) {
        if (item == null) {
            return "finding[" + index + "] must be an object";
        }
        String[] required = {"title", "type", "severity", "file", "line", "methodName",
                "description", "recommendation", "ruleCode", "proofStatus", "confidence",
                "evidence", "httpRequests"};
        for (String key : required) {
            if (!item.containsKey(key)) {
                return "finding[" + index + "] missing required field " + key;
            }
        }
        String[] textFields = {"title", "type", "severity", "file", "description",
                "recommendation", "ruleCode", "proofStatus"};
        for (String key : textFields) {
            if (!(item.get(key) instanceof String) || !StringUtils.hasText(item.getString(key))) {
                return "finding[" + index + "]." + key + " must be a non-empty string";
            }
        }
        String severity = item.getString("severity").trim().toUpperCase(Locale.ROOT);
        if (!("CRITICAL".equals(severity) || "HIGH".equals(severity) || "MEDIUM".equals(severity)
                || "LOW".equals(severity) || "INFO".equals(severity))) {
            return "finding[" + index + "].severity must be CRITICAL/HIGH/MEDIUM/LOW/INFO";
        }
        String proofStatus = item.getString("proofStatus").trim().toUpperCase(Locale.ROOT);
        if (!("PROVEN".equals(proofStatus) || "CANDIDATE".equals(proofStatus)
                || "SANITIZED".equals(proofStatus) || "NOT_REACHABLE".equals(proofStatus)
                || "INCONCLUSIVE".equals(proofStatus))) {
            return "finding[" + index + "].proofStatus is not a supported verdict";
        }
        Object line = item.get("line");
        if (!(line instanceof Number) || ((Number) line).intValue() < 0
                || ((Number) line).doubleValue() != ((Number) line).intValue()) {
            return "finding[" + index + "].line must be a non-negative integer (use 0 when unknown)";
        }
        Object methodName = item.get("methodName");
        if (!(methodName instanceof String)) {
            return "finding[" + index + "].methodName must be a string (use an empty string when unknown)";
        }
        String file = item.getString("file");
        if (!isRelativeTargetPath(file)) {
            return "finding[" + index + "].file must be a relative path under /target";
        }
        for (String key : new String[]{"rulePattern", "degradationReason"}) {
            if (item.containsKey(key) && item.get(key) != null && !(item.get(key) instanceof String)) {
                return "finding[" + index + "]." + key + " must be a string";
            }
        }
        if (item.containsKey("scoreBreakdown") && item.get("scoreBreakdown") != null
                && !(item.get("scoreBreakdown") instanceof Map)) {
            return "finding[" + index + "].scoreBreakdown must be an object";
        }
        for (String key : new String[]{"chains", "entryReach"}) {
            if (item.containsKey(key) && item.get(key) != null && !(item.get(key) instanceof Collection)) {
                return "finding[" + index + "]." + key + " must be an array";
            }
            if (item.get(key) instanceof Collection) {
                int rowIndex = 0;
                for (Object row : (Collection<?>) item.get(key)) {
                    if (!(row instanceof Map)) {
                        return "finding[" + index + "]." + key + "[" + rowIndex + "] must be an object";
                    }
                    rowIndex++;
                }
            }
        }
        Object confidence = item.get("confidence");
        if (!(confidence instanceof Number)) {
            return "finding[" + index + "].confidence must be a number in [0,1]";
        }
        double score = ((Number) confidence).doubleValue();
        if (Double.isNaN(score) || Double.isInfinite(score) || score < 0D || score > 1D) {
            return "finding[" + index + "].confidence must be a number in [0,1]";
        }
        Object evidence = item.get("evidence");
        String evidenceError = validateEvidence(evidence, index);
        if (evidenceError != null) {
            return evidenceError;
        }
        Object packets = item.get("httpRequests");
        if (!(packets instanceof Collection)) {
            return "finding[" + index + "].httpRequests must be an array";
        }
        int packetIndex = 0;
        for (Object packet : (Collection<?>) packets) {
            if (!(packet instanceof Map)) {
                return "finding[" + index + "].httpRequests[" + packetIndex + "] must be an object";
            }
            Object raw = ((Map<?, ?>) packet).get("raw");
            if (!(raw instanceof String) || !StringUtils.hasText((String) raw)) {
                return "finding[" + index + "].httpRequests[" + packetIndex + "] requires raw";
            }
            Object verified = ((Map<?, ?>) packet).get("verified");
            if (((Map<?, ?>) packet).containsKey("verified") && verified == null) {
                return "finding[" + index + "].httpRequests[" + packetIndex
                        + "] verified must be omitted or false";
            }
            if (verified != null && !(verified instanceof Boolean)) {
                return "finding[" + index + "].httpRequests[" + packetIndex
                        + "] verified must be boolean";
            }
            if (Boolean.TRUE.equals(verified)) {
                return "finding[" + index + "].httpRequests[" + packetIndex
                        + "] verified must be false or omitted for model-produced templates";
            }
            String request = ((String) raw).trim();
            String[] lines = request.split("\\r?\\n", -1);
            if (lines.length < 3 || !isSafeRequestLine(lines[0])
                    || !hasHostHeader(lines)) {
                return "finding[" + index + "].httpRequests[" + packetIndex
                        + "] raw must contain a request line and Host: target.invalid";
            }
            packetIndex++;
        }
        return null;
    }

    /** Keep model-produced packets in origin-form so an external host cannot
     * leak through an absolute-form proxy request target. */
    private static boolean isSafeRequestLine(String line) {
        return line != null
                && line.matches("[A-Za-z]+\\s+(?:/(?!/)[^\\s]*|\\*)\\s+HTTP/\\d(?:\\.\\d)?");
    }

    private static String validateEvidence(Object evidence, int index) {
        if (evidence instanceof String) {
            return StringUtils.hasText((String) evidence)
                    ? null : "finding[" + index + "].evidence text must not be empty";
        }
        if (!(evidence instanceof Collection)) {
            return "finding[" + index + "].evidence must be text or structured steps";
        }
        if (((Collection<?>) evidence).isEmpty()) {
            return "finding[" + index + "].evidence must contain at least one step";
        }
        int stepIndex = 0;
        for (Object step : (Collection<?>) evidence) {
            if (!(step instanceof Map)) {
                return "finding[" + index + "].evidence[" + stepIndex + "] must be an object";
            }
            String error = validateEvidenceStep((Map<?, ?>) step, index, stepIndex);
            if (error != null) {
                return error;
            }
            stepIndex++;
        }
        return null;
    }

    private static String validateEvidenceStep(Map<?, ?> step, int findingIndex, int stepIndex) {
        Object description = step.get("description");
        if (!(description instanceof String) || !StringUtils.hasText((String) description)) {
            return "finding[" + findingIndex + "].evidence[" + stepIndex
                    + "].description must be a non-empty string";
        }
        return null;
    }

    private static boolean hasHostHeader(String[] lines) {
        // Only inspect the header block. A body line containing "Host:
        // target.invalid" must not make an otherwise malformed packet valid.
        for (String line : lines) {
            if (line.trim().isEmpty()) {
                break;
            }
            if (line.regionMatches(true, 0, "Host:", 0, 5)
                    && line.substring(5).trim().matches("(?i)target\\.invalid(?::[0-9]{1,5})?")) {
                return true;
            }
        }
        return false;
    }

    private static boolean isRelativeTargetPath(String value) {
        if (!StringUtils.hasText(value)) {
            return false;
        }
        String path = value.trim().replace('\\', '/');
        if (path.startsWith("/") || path.startsWith("~") || path.indexOf('\0') >= 0
                || path.matches("^[A-Za-z]:.*") || path.contains("://")) {
            return false;
        }
        String[] segments = path.split("/");
        for (String segment : segments) {
            if ("..".equals(segment)) {
                return false;
            }
        }
        return true;
    }

    private static UnifiedFinding toFinding(JSONObject item) {
        String title = firstText(item, "title", "name", "ruleCode");
        Object evidenceValue = item.get("evidence");
        String description = firstText(item, "description", "detail");
        if (!StringUtils.hasText(description) && evidenceValue instanceof String) {
            description = String.valueOf(evidenceValue).trim();
        }
        if (!StringUtils.hasText(title) && !StringUtils.hasText(description)) {
            return null;
        }
        String type = normalizeType(firstText(item, "type", "category", "ruleCode"));
        String file = firstText(item, "file", "path", "filename");
        Integer line = firstInt(item, "line", "startLine", "lineNumber");
        HttpRequestSanitizer.Result httpPackets = parseHttpRequests(item);
        UnifiedFinding finding = UnifiedFinding.builder()
                .title(StringUtils.hasText(title) ? title : type)
                .description(description)
                .recommendation(firstText(item, "recommendation", "fix", "remediation"))
                .type(type)
                .severity(normalizeSeverity(firstText(item, "severity", "level")))
                .file(file)
                .line(line)
                .methodName(firstText(item, "methodName", "method", "function"))
                .ruleCode(defaultText(firstText(item, "ruleCode", "ruleId", "id"), type))
                .ruleVersion(firstText(item, "ruleVersion"))
                .rulePattern(firstText(item, "rulePattern", "sink", "entry"))
                .proofStatus(FindingVerdict.resolve(firstText(item, "proofStatus", "verdict", "evidence_status"), null))
                .confidenceScore(firstDouble(item, "confidence", "confidenceScore"))
                .degradationReason(firstText(item, "degradationReason", "degradation", "limitation"))
                .scoreBreakdown(toMap(item.get("scoreBreakdown")))
                .chains(toMapList(item.get("chains"), MAX_STRUCTURED_ROWS))
                .entryReach(toMapList(item.get("entryReach"), MAX_STRUCTURED_ROWS))
                .httpRequests(httpPackets.getPackets())
                .httpRequestsTruncated(httpPackets.isTruncated())
                .build();
        List<EvidenceStep> evidence = parseEvidence(evidenceValue, firstText(item, "rationale"), file,
                line, finding.getMethodName());
        if (!evidence.isEmpty()) {
            finding.setEvidence(evidence);
        }
        if (finding.getConfidenceScore() == null) {
            finding.setConfidenceScore(0.55D);
        }
        if (finding.getProofStatus() == FindingVerdict.PROVEN && finding.getConfidenceScore() < 0.8D) {
            finding.setProofStatus(FindingVerdict.CANDIDATE);
        }
        return finding;
    }

    /** Preserve structured evidence steps so the Web detail view can render the path. */
    private static List<EvidenceStep> parseEvidence(Object value, String rationale,
                                                     String file, Integer line, String methodName) {
        List<EvidenceStep> steps = new ArrayList<EvidenceStep>();
        if (value instanceof Collection) {
            int sequence = 1;
            for (Object rawStep : (Collection<?>) value) {
                if (steps.size() >= MAX_EVIDENCE_STEPS) {
                    break;
                }
                JSONObject step = asObject(rawStep);
                if (step == null) {
                    continue;
                }
                String text = firstText(step, "description", "evidence", "detail", "text");
                if (!StringUtils.hasText(text)) {
                    continue;
                }
                Integer suppliedSequence = firstInt(step, "sequence", "index", "order");
                steps.add(EvidenceStep.builder()
                        .sequence(suppliedSequence != null ? suppliedSequence : sequence)
                        .kind(defaultText(firstText(step, "kind", "type"), "ai-mem-playbook"))
                        .role(defaultText(firstText(step, "role"), "analysis"))
                        .file(defaultText(firstText(step, "file", "path"), file))
                        .line(firstInt(step, "line", "startLine", "lineNumber") != null
                                ? firstInt(step, "line", "startLine", "lineNumber") : line)
                        .methodName(defaultText(firstText(step, "methodName", "method", "function"), methodName))
                        .methodSignature(firstText(step, "methodSignature", "signature"))
                        .logicalId(firstText(step, "logicalId", "id"))
                        .variable(firstText(step, "variable"))
                        .taintState(firstText(step, "taintState", "state"))
                        .description(text)
                        .attributes(toMap(step.get("attributes")))
                        .build());
                sequence++;
            }
        } else if (value instanceof JSONObject || value instanceof Map) {
            return parseEvidence(Collections.singletonList(value), rationale, file, line, methodName);
        } else if (value instanceof String && StringUtils.hasText((String) value)) {
            steps.add(EvidenceStep.builder().sequence(1).kind("ai-mem-playbook").role("analysis")
                    .file(file).line(line).methodName(methodName).description(((String) value).trim()).build());
        } else if (StringUtils.hasText(rationale)) {
            steps.add(EvidenceStep.builder().sequence(1).kind("ai-mem-playbook").role("analysis")
                    .file(file).line(line).methodName(methodName).description(rationale).build());
        }
        return steps;
    }

    private static JSONObject asObject(Object value) {
        if (value instanceof JSONObject) {
            return (JSONObject) value;
        }
        if (!(value instanceof Map)) {
            return null;
        }
        JSONObject object = new JSONObject();
        int fields = 0;
        for (Map.Entry<?, ?> entry : ((Map<?, ?>) value).entrySet()) {
            if (entry.getKey() == null || ++fields > MAX_MAP_FIELDS) {
                break;
            }
            object.put(String.valueOf(entry.getKey()), entry.getValue());
        }
        return object;
    }

    private static Map<String, Object> toMap(Object value) {
        JSONObject object = asObject(value);
        if (object == null || object.isEmpty()) {
            return null;
        }
        Map<String, Object> result = new LinkedHashMap<String, Object>();
        int fields = 0;
        for (Map.Entry<String, Object> entry : object.entrySet()) {
            if (++fields > MAX_MAP_FIELDS) {
                break;
            }
            result.put(entry.getKey(), entry.getValue());
        }
        return result;
    }

    private static List<Map<String, Object>> toMapList(Object value, int maxRows) {
        if (!(value instanceof Collection)) {
            return Collections.emptyList();
        }
        List<Map<String, Object>> rows = new ArrayList<Map<String, Object>>();
        for (Object item : (Collection<?>) value) {
            if (rows.size() >= maxRows) {
                break;
            }
            Map<String, Object> row = toMap(item);
            if (row != null) {
                rows.add(row);
            }
        }
        return rows;
    }

    /** Preserve model supplied raw HTTP packets in the structured finding envelope. */
    private static HttpRequestSanitizer.Result parseHttpRequests(JSONObject item) {
        Object value = item.get("httpRequests");
        if (value == null) {
            value = item.get("httpRequest");
        }
        if (value == null) {
            value = item.get("http");
        }
        if (value == null) {
            return HttpRequestSanitizer.sanitizePackets(null);
        }
        HttpRequestSanitizer.Result result = HttpRequestSanitizer.sanitizePackets(value);
        // AI output is untrusted replay material. A model cannot establish that a
        // request was actually sent, so never carry a self-asserted verified=true
        // flag into the Web/API evidence envelope.
        for (Map<String, Object> packet : result.getPackets()) {
            if (packet.containsKey("verified")) {
                packet.put("verified", Boolean.FALSE);
            }
        }
        return result;
    }

    public static JSONArray extractArray(String raw) {
        if (!StringUtils.hasText(raw)) {
            return null;
        }
        String text = stripFence(raw.trim());
        try {
            Object parsed = JSON.parse(text);
            return asFindingArray(parsed);
        } catch (Exception ignored) {
            int start = text.indexOf('{');
            int end = text.lastIndexOf('}');
            if (start >= 0 && end > start) {
                try {
                    return asFindingArray(JSON.parse(text.substring(start, end + 1)));
                } catch (Exception ignoredAgain) {
                    return null;
                }
            }
            return null;
        }
    }

    private static JSONArray asFindingArray(Object parsed) {
        if (parsed instanceof JSONArray) {
            return (JSONArray) parsed;
        }
        if (parsed instanceof JSONObject) {
            JSONObject object = (JSONObject) parsed;
            JSONArray findings = object.getJSONArray("findings");
            if (findings != null) {
                return findings;
            }
            JSONArray results = object.getJSONArray("results");
            if (results != null) {
                return results;
            }
        }
        return null;
    }

    private static String stripFence(String text) {
        String trimmed = text.trim();
        if (trimmed.startsWith("```")) {
            int newline = trimmed.indexOf('\n');
            int end = trimmed.lastIndexOf("```");
            if (newline > 0 && end > newline) {
                return trimmed.substring(newline + 1, end).trim();
            }
        }
        return trimmed;
    }

    private static String normalizeType(String raw) {
        if (!StringUtils.hasText(raw)) {
            return "ACCESS_CONTROL";
        }
        String value = raw.trim().toUpperCase(Locale.ROOT).replace('-', '_').replace(' ', '_');
        if (value.contains("IDOR") || value.contains("OBJECT_SCOPE") || value.contains("HORIZONTAL")) {
            return "IDOR";
        }
        if (value.contains("AUTH") || value.contains("PRIVILEGE") || value.contains("越权")
                || value.contains("权限") || value.contains("ACCESS")) {
            return "ACCESS_CONTROL";
        }
        if (value.contains("SQL")) {
            return "SQL_INJECTION";
        }
        if (value.contains("COMMAND") || value.contains("RCE")) {
            return "COMMAND_INJECTION";
        }
        if (value.contains("SSRF")) {
            return "SSRF";
        }
        if (value.contains("XSS")) {
            return "XSS";
        }
        if (value.contains("PATH") || value.contains("TRAVERSAL") || value.contains("FILE_READ")) {
            return "PATH_TRAVERSAL";
        }
        return value.length() > 64 ? "ACCESS_CONTROL" : value;
    }

    private static String normalizeSeverity(String raw) {
        if (!StringUtils.hasText(raw)) {
            return "MEDIUM";
        }
        String value = raw.trim().toUpperCase(Locale.ROOT);
        if ("CRITICAL".equals(value) || "HIGH".equals(value) || "MEDIUM".equals(value) || "LOW".equals(value)
                || "INFO".equals(value)) {
            return value;
        }
        if (value.contains("严重") || value.contains("高")) {
            return "HIGH";
        }
        if (value.contains("低")) {
            return "LOW";
        }
        return "MEDIUM";
    }

    private static String firstText(JSONObject item, String... keys) {
        for (String key : keys) {
            String value = item.getString(key);
            if (StringUtils.hasText(value)) {
                return value.trim();
            }
        }
        return "";
    }

    private static Integer firstInt(JSONObject item, String... keys) {
        for (String key : keys) {
            Integer value = item.getInteger(key);
            if (value != null && value.intValue() >= 0) {
                return value;
            }
        }
        return null;
    }

    private static Double firstDouble(JSONObject item, String... keys) {
        for (String key : keys) {
            Double value = item.getDouble(key);
            if (value != null) {
                return value;
            }
        }
        return null;
    }

    private static String defaultText(String value, String fallback) {
        return StringUtils.hasText(value) ? value : fallback;
    }
}
