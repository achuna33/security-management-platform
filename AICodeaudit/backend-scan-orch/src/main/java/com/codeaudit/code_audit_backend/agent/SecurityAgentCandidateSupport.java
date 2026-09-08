package com.codeaudit.code_audit_backend.agent;

import com.alibaba.fastjson2.JSON;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

final class SecurityAgentCandidateSupport {

    static final String EVIDENCE_SCHEMA_VERSION = "1.0";
    static final String RULE_VERSION = "2026.07.1";

    private SecurityAgentCandidateSupport() {
    }

    static SecurityAgentCandidate candidate(SecurityAgentAnalysisContext context,
                                            String module,
                                            String ruleKey,
                                            String filePath,
                                            int lineNumber,
                                            String anchor,
                                            String title,
                                            String severity,
                                            double confidence,
                                            String description,
                                            String recommendation,
                                            Map<String, Object> evidence) {
        String normalizedFilePath = SecurityAgentSourceReader.normalizePath(filePath);
        int normalizedLine = Math.max(1, lineNumber);
        String evidenceLevel = SecurityAgentEvidenceLevel.normalize(
                evidence != null ? stringValue(evidence.get("evidenceLevel")) : null);
        return SecurityAgentCandidate.builder()
                .module(module)
                .ruleKey(ruleKey)
                .ruleVersion(RULE_VERSION)
                .fingerprint(fingerprint(
                        context != null ? context.getProjectId() : null,
                        module, ruleKey, normalizedFilePath, anchor))
                .title(title)
                .severity(severity)
                .filePath(normalizedFilePath)
                .lineNumber(normalizedLine)
                .confidence(confidence)
                .evidenceLevel(evidenceLevel)
                .verificationStatus(SecurityAgentVerificationStatus.STATIC_DETECTED.value())
                .description(description)
                .recommendation(recommendation)
                .evidenceJson(JSON.toJSONString(bundle(
                        context, module, ruleKey, normalizedFilePath, normalizedLine,
                        evidenceLevel, evidence)))
                .build();
    }

    static Map<String, Object> evidence(String signal, int lineNumber) {
        Map<String, Object> evidence = new LinkedHashMap<String, Object>();
        evidence.put("signal", signal);
        evidence.put("line", lineNumber);
        return evidence;
    }

    private static SecurityAgentEvidenceBundle bundle(SecurityAgentAnalysisContext context,
                                                      String module,
                                                      String ruleKey,
                                                      String filePath,
                                                      int lineNumber,
                                                      String evidenceLevel,
                                                      Map<String, Object> evidence) {
        Map<String, Object> facts = new LinkedHashMap<String, Object>();
        String signal = null;
        Integer line = lineNumber;
        List<String> limitations = Collections.emptyList();
        if (evidence != null) {
            facts.putAll(evidence);
            signal = stringValue(evidence.get("signal"));
            Object evidenceLine = evidence.get("line");
            if (evidenceLine instanceof Number) {
                line = ((Number) evidenceLine).intValue();
            }
            limitations = stringList(evidence.get("limitations"));
        }
        facts.remove("evidenceLevel");
        facts.remove("limitations");
        SecurityAgentEvidenceRedactor.Result redacted =
                SecurityAgentEvidenceRedactor.redact(facts);
        facts = redacted.getFacts();
        Map<String, Object> location = new LinkedHashMap<String, Object>();
        location.put("filePath", filePath);
        location.put("startLine", lineNumber);
        location.put("endLine", lineNumber);
        List<Map<String, Object>> locations = new ArrayList<Map<String, Object>>();
        locations.add(location);

        Map<String, Object> redaction = new LinkedHashMap<String, Object>();
        redaction.put("applied", redacted.isApplied());
        redaction.put("placeholder", SecurityAgentEvidenceRedactor.PLACEHOLDER);

        return SecurityAgentEvidenceBundle.builder()
                .schemaVersion(EVIDENCE_SCHEMA_VERSION)
                .ruleVersion(RULE_VERSION)
                .artifactSha256(context != null ? context.getArtifactSha256() : null)
                .module(module)
                .ruleKey(ruleKey)
                .evidenceLevel(evidenceLevel)
                .signal(signal)
                .line(line)
                .locations(locations)
                .facts(facts)
                .redaction(redaction)
                .limitations(limitations)
                .build();
    }

    static String fingerprint(Long projectId,
                              String module,
                              String ruleKey,
                              String filePath,
                              String anchor) {
        String raw = String.format(Locale.ROOT, "agent|v1|%s|%s|%s|%s|%s",
                projectId == null ? "" : projectId,
                module == null ? "" : module,
                ruleKey == null ? "" : ruleKey,
                SecurityAgentSourceReader.normalizePath(filePath),
                anchor == null ? "" : anchor.trim().toLowerCase(Locale.ROOT));
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] bytes = digest.digest(raw.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder();
            for (byte b : bytes) {
                hex.append(String.format(Locale.ROOT, "%02x", b & 0xff));
            }
            return "agent|" + hex.toString();
        } catch (Exception ignored) {
            return raw;
        }
    }

    private static String stringValue(Object value) {
        return value == null ? null : String.valueOf(value);
    }

    private static List<String> stringList(Object value) {
        if (!(value instanceof Iterable)) {
            return Collections.emptyList();
        }
        List<String> values = new ArrayList<String>();
        for (Object item : (Iterable<?>) value) {
            if (item != null) {
                values.add(String.valueOf(item));
            }
        }
        return values;
    }
}
