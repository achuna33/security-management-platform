package com.codeaudit.code_audit_backend.agent;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Component
public class AuthorizationDependencyBypassStaticVerifier implements SecurityAgentStaticVerifier {

    static final String QUERY_KEY = "AUTHZ_DEPENDENCY_BYPASS.STATIC_V0";
    static final String QUERY_VERSION = SecurityAgentVerificationPlanner.QUERY_PACK_VERSION;

    @Override
    public boolean supports(SecurityAgentCandidate candidate) {
        return candidate != null
                && SecurityAgentModules.AUTHZ.equalsIgnoreCase(candidate.getModule())
                && "AUTHZ_DEPENDENCY_BYPASS".equals(candidate.getRuleKey());
    }

    @Override
    public SecurityAgentVerifyResult verify(SecurityAgentAnalysisContext context,
                                            SecurityAgentCandidate candidate) {
        JSONObject facts = evidenceFacts(candidate);
        if (facts == null) {
            return inconclusive(candidate, "AUTHZ_DEPENDENCY_FACTS_MISSING",
                    "缺少依赖绕过结构化证据，无法完成静态复核",
                    Collections.singletonList("dependency-evidence-facts"));
        }
        String packageName = facts.getString("dependencyPackage");
        String version = facts.getString("dependencyVersion");
        Integer matchedCount = facts.getInteger("matchedFindingCount");
        if (!StringUtils.hasText(packageName) || !StringUtils.hasText(version)
                || matchedCount == null || matchedCount.intValue() <= 0) {
            return inconclusive(candidate, "AUTHZ_DEPENDENCY_FACTS_INCOMPLETE",
                    "候选缺少包名、版本或命中漏洞证据",
                    Collections.singletonList("dependencyPackage/dependencyVersion/matchedFindingCount"));
        }
        Map<String, Object> resultFacts = new LinkedHashMap<String, Object>();
        resultFacts.put("dependencyPackage", packageName);
        resultFacts.put("dependencyVersion", version);
        resultFacts.put("dependencyEcosystem", facts.getString("dependencyEcosystem"));
        resultFacts.put("matchedFindingCount", matchedCount);
        resultFacts.put("matchedVulnIds", facts.getJSONArray("matchedVulnIds"));
        resultFacts.put("matchedSummaries", facts.getJSONArray("matchedSummaries"));
        resultFacts.put("authUsageMatched", facts.getBooleanValue("authUsageMatched"));
        resultFacts.put("dependencySourcePath", facts.getString("dependencySourcePath"));
        resultFacts.put("dependencyResolutionSource", facts.getString("dependencyResolutionSource"));
        resultFacts.put("dependencyResolutionConfidence", facts.getString("dependencyResolutionConfidence"));
        resultFacts.put("vulnerabilitySeverity", facts.getString("vulnerabilitySeverity"));
        resultFacts.put("vulnerabilityPublished", facts.getString("vulnerabilityPublished"));
        return result(candidate, SecurityAgentVerificationStatus.VERIFIED.value(),
                SecurityAgentEvidenceLevel.normalize(candidate.getEvidenceLevel()),
                "AUTHZ_DEPENDENCY_BYPASS_CONFIRMED",
                "依赖组件命中已知鉴权绕过类漏洞，结构化证据足以确认候选",
                resultFacts, path(candidate, facts), limitations());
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
                Collections.<Map<String, Object>>emptyList(), limitations());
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
        Map<String, Object> entry = new LinkedHashMap<String, Object>();
        entry.put("kind", "DEPENDENCY_EVIDENCE");
        entry.put("filePath", candidate.getFilePath());
        entry.put("line", candidate.getLineNumber());
        entry.put("operation", facts.getString("dependencyPackage"));
        path.add(entry);
        return path;
    }

    private List<String> limitations() {
        return Collections.singletonList("当前 V0 只复核依赖情报与代码使用证据，不执行真实依赖复现");
    }
}
