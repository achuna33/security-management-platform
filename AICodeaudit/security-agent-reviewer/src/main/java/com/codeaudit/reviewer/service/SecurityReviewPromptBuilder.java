package com.codeaudit.reviewer.service;

import com.codeaudit.reviewer.model.CandidateDto;
import com.codeaudit.reviewer.model.ReviewRequest;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

@Component
public class SecurityReviewPromptBuilder {

    public static final String PROMPT_VERSION = "2026.07.3";
    private static final int MAX_TEXT_LENGTH = 240;
    private static final int MAX_COLLECTION_ITEMS = 6;
    private static final int MAX_OBJECT_FIELDS = 8;
    private static final Set<String> PROMPT_FACT_KEYS =
            Collections.unmodifiableSet(new LinkedHashSet<>(Arrays.asList(
                    "signal", "line", "entryLine", "sinkLine", "methodSignatureLine",
                    "bodyStartLine", "bodyEndLine", "method", "mapping",
                    "authorizationGuard", "resourceParameter", "identityParameter",
                    "detectedSink", "configKey", "sourceType",
                    "profile", "activeProfiles", "effectiveValueClass", "resolverVersion",
                    "provenance", "sink", "operation", "algorithm", "mode", "padding",
                    "verificationCall", "redactionMode")));

    private final ObjectMapper objectMapper;

    public SecurityReviewPromptBuilder(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
    }

    public String systemPrompt() {
        return "你是安全代码审计复核 Agent。"
                + "你的任务是复核静态规则产出的候选漏洞，降低误报，并指出能力缺口。"
                + "只输出 JSON，不输出 Markdown。"
                + "禁止泄露或还原已脱敏的密钥、Token、密码。"
                + "必须为每个输入候选返回且只返回一个 decisions 项。"
                + "decision 只能是 ACCEPTED 或 REJECTED。"
                + "如果证据不足，不要臆测，使用 REJECTED 并说明 reasonCode。"
                + "禁止返回输入中不存在的 fingerprint。"
                + "输出字段必须为 decisions、capabilityGaps、summary、promptVersion；"
                + "decisions 项必须包含 fingerprint、decision、reasonCode、reason、confidence。";
    }

    public String userPrompt(ReviewRequest request, boolean includeEvidence) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("runId", request.getRunId());
        payload.put("projectId", request.getProjectId());
        payload.put("auditTaskId", request.getAuditTaskId());
        payload.put("runMode", request.getRunMode());
        payload.put("promptVersion", PROMPT_VERSION);
        payload.put("reviewPolicy", "保留有明确证据的越权、配置、加密、脱敏绕过候选；证据不足或仅靠命名猜测的候选应驳回。");
        payload.put("candidates", compactCandidates(request.getCandidates(), includeEvidence));
        try {
            return objectMapper.writeValueAsString(payload);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("failed to serialize review prompt", e);
        }
    }

    private List<Map<String, Object>> compactCandidates(List<CandidateDto> candidates,
                                                        boolean includeEvidence) {
        List<Map<String, Object>> result = new ArrayList<>();
        if (candidates == null) {
            return result;
        }
        for (CandidateDto candidate : candidates) {
            if (candidate == null) {
                continue;
            }
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("fingerprint", candidate.getFingerprint());
            item.put("module", candidate.getModule());
            item.put("ruleKey", candidate.getRuleKey());
            item.put("ruleVersion", candidate.getRuleVersion());
            item.put("severity", candidate.getSeverity());
            item.put("filePath", truncate(candidate.getFilePath()));
            item.put("lineNumber", candidate.getLineNumber());
            item.put("confidence", candidate.getConfidence());
            item.put("evidenceLevel", candidate.getEvidenceLevel());
            item.put("verificationStatus", candidate.getVerificationStatus());
            if (includeEvidence) {
                Map<String, Object> evidenceFacts = compactEvidence(candidate.getEvidenceJson());
                if (!evidenceFacts.isEmpty()) {
                    item.put("evidenceFacts", evidenceFacts);
                }
            }
            result.add(item);
        }
        return result;
    }

    private Map<String, Object> compactEvidence(String evidenceJson) {
        Map<String, Object> result = new LinkedHashMap<>();
        if (!StringUtils.hasText(evidenceJson)) {
            return result;
        }
        try {
            JsonNode root = objectMapper.readTree(evidenceJson);
            if (root == null || !root.isObject()) {
                return result;
            }
            copySelectedFacts(root, result);
            JsonNode facts = root.get("facts");
            if (facts != null && facts.isObject()) {
                copySelectedFacts(facts, result);
            }
            JsonNode limitations = root.get("limitations");
            if (limitations != null && !limitations.isNull()) {
                result.put("limitations", compactNode(limitations, 0));
            }
            return result;
        } catch (JsonProcessingException ignored) {
            return result;
        }
    }

    private void copySelectedFacts(JsonNode source, Map<String, Object> target) {
        for (String key : PROMPT_FACT_KEYS) {
            JsonNode value = source.get(key);
            if (value != null && !value.isNull()) {
                target.put(key, compactNode(value, 0));
            }
        }
    }

    private Object compactNode(JsonNode node, int depth) {
        if (node == null || node.isNull()) {
            return null;
        }
        if (node.isBoolean()) {
            return node.booleanValue();
        }
        if (node.isIntegralNumber()) {
            return node.longValue();
        }
        if (node.isFloatingPointNumber()) {
            return node.doubleValue();
        }
        if (node.isTextual()) {
            return truncate(node.textValue());
        }
        if (node.isArray()) {
            List<Object> values = new ArrayList<>();
            int count = 0;
            for (JsonNode item : node) {
                if (count >= MAX_COLLECTION_ITEMS) {
                    break;
                }
                values.add(compactNode(item, depth + 1));
                count++;
            }
            return values;
        }
        if (node.isObject()) {
            Map<String, Object> values = new LinkedHashMap<>();
            Iterator<Map.Entry<String, JsonNode>> fields = node.fields();
            int count = 0;
            while (fields.hasNext() && count < MAX_OBJECT_FIELDS) {
                Map.Entry<String, JsonNode> field = fields.next();
                if (isSensitiveKey(field.getKey())) {
                    continue;
                }
                if (depth >= 2 && !field.getValue().isValueNode()) {
                    continue;
                }
                Object compacted = compactNode(field.getValue(), depth + 1);
                if (compacted != null) {
                    values.put(field.getKey(), compacted);
                }
                count++;
            }
            return values;
        }
        return null;
    }

    private boolean isSensitiveKey(String key) {
        if (key == null) {
            return false;
        }
        String normalized = key.toLowerCase(java.util.Locale.ROOT);
        return normalized.contains("password")
                || normalized.contains("secret")
                || normalized.contains("token")
                || normalized.contains("apikey")
                || normalized.contains("api_key")
                || normalized.contains("privatekey")
                || normalized.contains("private_key")
                || normalized.equals("value")
                || normalized.equals("rawvalue")
                || normalized.equals("raw_value");
    }

    private String truncate(String value) {
        if (value == null) {
            return null;
        }
        String normalized = value.trim();
        return normalized.length() > MAX_TEXT_LENGTH
                ? normalized.substring(0, MAX_TEXT_LENGTH)
                : normalized;
    }
}
