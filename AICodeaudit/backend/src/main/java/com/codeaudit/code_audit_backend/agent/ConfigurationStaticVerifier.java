package com.codeaudit.code_audit_backend.agent;

import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.ArrayList;

@Component
public class ConfigurationStaticVerifier implements SecurityAgentStaticVerifier {

    static final String QUERY_KEY = "CONFIG_EFFECTIVE_VALUE.STATIC_V0";
    static final String QUERY_VERSION = SecurityAgentVerificationPlanner.QUERY_PACK_VERSION;

    @Override
    public boolean supports(SecurityAgentCandidate candidate) {
        return candidate != null
                && SecurityAgentModules.CONFIG.equalsIgnoreCase(candidate.getModule())
                && StringUtils.hasText(candidate.getRuleKey())
                && candidate.getRuleKey().startsWith("CONFIG_");
    }

    @Override
    public SecurityAgentVerifyResult verify(SecurityAgentAnalysisContext context,
                                            SecurityAgentCandidate candidate) {
        JSONObject facts = evidenceFacts(candidate);
        if (facts == null) {
            return inconclusive(candidate, "CONFIG_EVIDENCE_MISSING",
                    "缺少有效配置证据包，无法确认配置是否生效",
                    Collections.singletonList("effective-config-facts"));
        }
        JSONArray unresolved = facts.getJSONArray("unresolvedReferences");
        if (unresolved != null && !unresolved.isEmpty()) {
            return inconclusive(candidate, "CONFIG_UNRESOLVED_REFERENCE",
                    "配置最终值仍包含未解析引用，不能宣称风险已在运行时生效",
                    Collections.singletonList("unresolvedReferences"));
        }
        Boolean profileMatched = facts.getBoolean("profileMatched");
        String profile = facts.getString("profile");
        if (StringUtils.hasText(profile) && Boolean.FALSE.equals(profileMatched)) {
            return inconclusive(candidate, "CONFIG_PROFILE_NOT_ACTIVE",
                    "候选配置来自未明确激活的 Profile，不能确认最终运行时生效",
                    Collections.singletonList("activeProfiles"));
        }
        if (!StringUtils.hasText(facts.getString("effectiveValueDigest"))
                || facts.getJSONArray("provenance") == null
                || facts.getJSONArray("provenance").isEmpty()) {
            return inconclusive(candidate, "CONFIG_PROVENANCE_INCOMPLETE",
                    "配置候选缺少最终值摘要或来源链，不能完成 Verify",
                    Collections.singletonList("effectiveValueDigest/provenance"));
        }
        String reasonCode = semanticReasonCode(candidate, facts);
        if (!StringUtils.hasText(reasonCode)) {
            return inconclusive(candidate, "CONFIG_RULE_SEMANTICS_UNCONFIRMED",
                    "配置候选具备最终值证明，但证据中的风险语义与规则类型不匹配",
                    Collections.singletonList("signal/effectiveValueSignal"));
        }
        Map<String, Object> resultFacts = new LinkedHashMap<String, Object>();
        resultFacts.put("configKey", facts.getString("configKey"));
        resultFacts.put("signal", facts.getString("signal"));
        resultFacts.put("effectiveValueSignal", facts.getString("effectiveValueSignal"));
        resultFacts.put("resolverVersion", facts.getString("resolverVersion"));
        resultFacts.put("sourceType", facts.getString("sourceType"));
        resultFacts.put("profile", facts.getString("profile"));
        resultFacts.put("profileMatched", facts.getBoolean("profileMatched"));
        resultFacts.put("effectiveValueClass", facts.getString("effectiveValueClass"));
        resultFacts.put("effectiveValueDigest", facts.getString("effectiveValueDigest"));
        resultFacts.put("provenanceCount", facts.getJSONArray("provenance").size());
        resultFacts.put("finalValueResolved", true);
        return result(candidate, SecurityAgentVerificationStatus.VERIFIED.value(),
                SecurityAgentEvidenceLevel.E3.value(), reasonCode,
                "配置候选已绑定最终有效值摘要、来源链和规则语义信号",
                resultFacts, path(candidate, facts), limitations());
    }

    private String semanticReasonCode(SecurityAgentCandidate candidate, JSONObject facts) {
        String ruleKey = candidate != null ? candidate.getRuleKey() : null;
        String signal = facts.getString("signal");
        String valueSignal = facts.getString("effectiveValueSignal");
        if ("CONFIG_WEAK_LITERAL_SECRET".equals(ruleKey)) {
            return "WEAK_LITERAL_SECRET".equals(valueSignal) ? "CONFIG_WEAK_LITERAL_SECRET_CONFIRMED" : null;
        }
        if ("CONFIG_PLAINTEXT_SECRET".equals(ruleKey)) {
            return "PLAINTEXT_LITERAL_SECRET".equals(valueSignal)
                    || "WEAK_LITERAL_SECRET".equals(valueSignal)
                    ? "CONFIG_PLAINTEXT_SECRET_CONFIRMED" : null;
        }
        if ("CONFIG_CORS_WILDCARD_WITH_CREDENTIALS".equals(ruleKey)) {
            return "wildcard-origin-with-credentials".equals(signal)
                    || "WILDCARD_WITH_CREDENTIALS".equals(valueSignal)
                    ? "CONFIG_CORS_WILDCARD_WITH_CREDENTIALS_CONFIRMED" : null;
        }
        if ("CONFIG_CORS_WILDCARD_ORIGIN".equals(ruleKey)) {
            return "wildcard-origin".equals(signal)
                    || "wildcard-origin-with-credentials".equals(signal)
                    || "WILDCARD_ORIGIN".equals(valueSignal)
                    || "WILDCARD_WITH_CREDENTIALS".equals(valueSignal)
                    ? "CONFIG_CORS_WILDCARD_ORIGIN_CONFIRMED" : null;
        }
        if ("CONFIG_TLS_VERIFICATION_DISABLED".equals(ruleKey)) {
            return "tls-verification-disabled".equals(signal)
                    || "TLS_VERIFICATION_DISABLED".equals(valueSignal)
                    ? "CONFIG_TLS_VERIFICATION_DISABLED_CONFIRMED" : null;
        }
        if ("CONFIG_INSECURE_PROTOCOL".equals(ruleKey)) {
            return "insecure-protocol".equals(signal)
                    || "INSECURE_PROTOCOL".equals(valueSignal)
                    ? "CONFIG_INSECURE_PROTOCOL_CONFIRMED" : null;
        }
        if ("CONFIG_SWAGGER_DOCUMENTATION_EXPOSED".equals(ruleKey)) {
            return "swagger-documentation-enabled".equals(signal)
                    || "swagger-production-protection-disabled".equals(signal)
                    || "SWAGGER_DOCS_ENABLED".equals(valueSignal)
                    || "SWAGGER_PRODUCTION_PROTECTION_DISABLED".equals(valueSignal)
                    ? "CONFIG_SWAGGER_DOCUMENTATION_EXPOSED_CONFIRMED" : null;
        }
        return StringUtils.hasText(signal) ? "CONFIG_EFFECTIVE_VALUE_CONFIRMED" : null;
    }

    private JSONObject evidenceFacts(SecurityAgentCandidate candidate) {
        try {
            JSONObject bundle = JSON.parseObject(candidate.getEvidenceJson());
            return bundle != null ? bundle.getJSONObject("facts") : null;
        } catch (Exception ignored) {
            return null;
        }
    }

    private SecurityAgentVerifyResult inconclusive(SecurityAgentCandidate candidate,
                                                   String reasonCode,
                                                   String reason,
                                                   List<String> missingFacts) {
        Map<String, Object> facts = new LinkedHashMap<String, Object>();
        facts.put("missingFacts", missingFacts);
        return result(candidate, SecurityAgentVerificationStatus.INCONCLUSIVE.value(),
                SecurityAgentEvidenceLevel.E2.value(), reasonCode, reason, facts,
                Collections.<Map<String, Object>>emptyList(),
                Collections.singletonList("当前 V0 无法证明最终运行时配置值"));
    }

    private SecurityAgentVerifyResult result(SecurityAgentCandidate candidate,
                                             String status,
                                             String evidenceLevel,
                                             String reasonCode,
                                             String reason,
                                             Map<String, Object> facts,
                                             List<Map<String, Object>> path,
                                             List<String> limitations) {
        return SecurityAgentVerifyResult.builder()
                .fingerprint(candidate.getFingerprint())
                .queryKey(QUERY_KEY)
                .queryVersion(QUERY_VERSION)
                .status(status)
                .evidenceLevel(evidenceLevel)
                .reasonCode(reasonCode)
                .reason(reason)
                .facts(facts)
                .path(path)
                .limitations(limitations)
                .build();
    }

    private List<Map<String, Object>> path(SecurityAgentCandidate candidate, JSONObject facts) {
        List<Map<String, Object>> path = new ArrayList<Map<String, Object>>();
        Map<String, Object> step = new LinkedHashMap<String, Object>();
        step.put("kind", "EFFECTIVE_CONFIG");
        step.put("filePath", candidate.getFilePath());
        step.put("line", candidate.getLineNumber());
        step.put("configKey", facts.getString("configKey"));
        step.put("sourceType", facts.getString("sourceType"));
        path.add(step);
        return path;
    }

    private List<String> limitations() {
        return Collections.singletonList("当前 V0 基于制品内配置和解析器来源链，不包含运行时外部覆盖");
    }
}
