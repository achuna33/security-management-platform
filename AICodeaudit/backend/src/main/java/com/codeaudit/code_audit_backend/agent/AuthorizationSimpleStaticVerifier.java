package com.codeaudit.code_audit_backend.agent;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

@Component
public class AuthorizationSimpleStaticVerifier implements SecurityAgentStaticVerifier {

    static final String QUERY_KEY = "AUTHZ_SIMPLE_STATIC_V0";
    static final String QUERY_VERSION = SecurityAgentVerificationPlanner.QUERY_PACK_VERSION;

    private static final List<String> SUPPORTED_RULES = Collections.unmodifiableList(Arrays.asList(
            "AUTHZ_BROAD_MATCHER_PERMIT_ALL",
            "AUTHZ_SWAGGER_ENDPOINT_PERMIT_ALL",
            "AUTHZ_CLIENT_CONTROLLED_IDENTITY",
            "AUTHZ_MISSING_MUTATION_GUARD",
            "AUTHZ_SENSITIVE_ENDPOINT_UNGUARDED"));

    @Override
    public boolean supports(SecurityAgentCandidate candidate) {
        return candidate != null
                && SecurityAgentModules.AUTHZ.equalsIgnoreCase(candidate.getModule())
                && SUPPORTED_RULES.contains(candidate.getRuleKey());
    }

    @Override
    public SecurityAgentVerifyResult verify(SecurityAgentAnalysisContext context,
                                            SecurityAgentCandidate candidate) {
        JSONObject facts = evidenceFacts(candidate);
        if (facts == null) {
            return inconclusive(candidate, "AUTHZ_EVIDENCE_MISSING",
                    "缺少 AUTHZ 结构化证据，无法完成轻量 Verify",
                    Collections.singletonList("authz-evidence-facts"));
        }
        String ruleKey = candidate.getRuleKey();
        if ("AUTHZ_BROAD_MATCHER_PERMIT_ALL".equals(ruleKey)) {
            return verifyBroadMatcher(candidate, facts);
        }
        if ("AUTHZ_SWAGGER_ENDPOINT_PERMIT_ALL".equals(ruleKey)) {
            return verifySwaggerMatcher(candidate, facts);
        }
        return verifyEndpointGuard(candidate, facts);
    }

    private SecurityAgentVerifyResult verifyBroadMatcher(SecurityAgentCandidate candidate,
                                                         JSONObject facts) {
        boolean signalMatched = "broad-security-matcher-bypass".equals(facts.getString("signal"));
        String matcherScope = facts.getString("matcherScope");
        boolean broadScope = "/**".equals(matcherScope) || "/api/**".equals(matcherScope);
        boolean bypassed = "bypassed".equals(facts.getString("authorization"));
        if (!signalMatched || !broadScope || !bypassed) {
            return inconclusive(candidate, "AUTHZ_BROAD_MATCHER_FACTS_UNCONFIRMED",
                    "候选缺少广泛路径放行的完整证据",
                    Collections.singletonList("signal/matcherScope/authorization"));
        }
        Map<String, Object> resultFacts = baseFacts(candidate, facts);
        resultFacts.put("matcherScope", matcherScope);
        resultFacts.put("authorization", "bypassed");
        return result(candidate, SecurityAgentVerificationStatus.VERIFIED.value(),
                SecurityAgentEvidenceLevel.E3.value(), "AUTHZ_BROAD_MATCHER_PERMIT_ALL_CONFIRMED",
                "安全配置对广泛路径范围直接放行，认证授权链路可能被绕过",
                resultFacts, path(candidate, facts, "SECURITY_CONFIG"), limitations());
    }

    private SecurityAgentVerifyResult verifySwaggerMatcher(SecurityAgentCandidate candidate,
                                                           JSONObject facts) {
        boolean signalMatched = "swagger-endpoint-permit-all".equals(facts.getString("signal"));
        String matcherScope = facts.getString("matcherScope");
        boolean swaggerScope = StringUtils.hasText(matcherScope)
                && (matcherScope.contains("swagger")
                || matcherScope.contains("api-docs")
                || matcherScope.contains("doc.html")
                || matcherScope.contains("webjars"));
        boolean bypassed = "bypassed".equals(facts.getString("authorization"));
        if (!signalMatched || !swaggerScope || !bypassed) {
            return inconclusive(candidate, "AUTHZ_SWAGGER_MATCHER_FACTS_UNCONFIRMED",
                    "候选缺少 Swagger/OpenAPI 文档路径放行的完整证据",
                    Collections.singletonList("signal/matcherScope/authorization"));
        }
        Map<String, Object> resultFacts = baseFacts(candidate, facts);
        resultFacts.put("matcherScope", matcherScope);
        resultFacts.put("authorization", "bypassed");
        resultFacts.put("documentationFamily", facts.getString("documentationFamily"));
        return result(candidate, SecurityAgentVerificationStatus.VERIFIED.value(),
                SecurityAgentEvidenceLevel.E3.value(), "AUTHZ_SWAGGER_ENDPOINT_PERMIT_ALL_CONFIRMED",
                "安全配置对 Swagger/OpenAPI 文档路径直接放行，接口文档可能被未授权访问",
                resultFacts, path(candidate, facts, "SECURITY_CONFIG"), limitations());
    }

    private SecurityAgentVerifyResult verifyEndpointGuard(SecurityAgentCandidate candidate,
                                                          JSONObject facts) {
        String expectedSignal = expectedSignal(candidate.getRuleKey());
        if (!expectedSignal.equals(facts.getString("signal"))) {
            return inconclusive(candidate, "AUTHZ_RULE_SIGNAL_MISMATCH",
                    "候选规则与 AUTHZ 证据信号不匹配",
                    Collections.singletonList("signal"));
        }
        if (!StringUtils.hasText(facts.getString("method"))
                || facts.getInteger("entryLine") == null
                || facts.getInteger("sinkLine") == null) {
            return inconclusive(candidate, "AUTHZ_ENDPOINT_FACTS_INCOMPLETE",
                    "候选缺少入口、危险操作或方法定位证据",
                    Collections.singletonList("method/entryLine/sinkLine"));
        }
        String authorizationGuard = facts.getString("authorizationGuard");
        if (StringUtils.hasText(authorizationGuard)
                && !"not-observed".equals(authorizationGuard)
                && !"authenticated-only".equals(authorizationGuard)) {
            return inconclusive(candidate, "AUTHZ_STRONG_GUARD_POSSIBLE",
                    "候选附近出现非空授权 Guard 信号，轻量 Verify 不直接确认",
                    Collections.singletonList("strong-authorization-guard"));
        }
        String reasonCode = reasonCode(candidate.getRuleKey());
        Map<String, Object> resultFacts = baseFacts(candidate, facts);
        resultFacts.put("method", facts.getString("method"));
        resultFacts.put("mapping", facts.getString("mapping"));
        resultFacts.put("authorizationGuard", authorizationGuard);
        resultFacts.put("detectedSink", facts.getString("detectedSink"));
        resultFacts.put("resourceParameter", facts.getString("resourceParameter"));
        resultFacts.put("identityParameter", facts.getString("identityParameter"));
        resultFacts.put("entryLine", facts.getInteger("entryLine"));
        resultFacts.put("sinkLine", facts.getInteger("sinkLine"));
        return result(candidate, SecurityAgentVerificationStatus.VERIFIED.value(),
                SecurityAgentEvidenceLevel.E3.value(), reasonCode,
                "Controller 入口到敏感操作之间未观察到明确角色、权限或资源范围授权",
                resultFacts, path(candidate, facts, "AUTHZ_ENDPOINT"), limitations());
    }

    private JSONObject evidenceFacts(SecurityAgentCandidate candidate) {
        try {
            JSONObject bundle = JSON.parseObject(candidate.getEvidenceJson());
            return bundle != null ? bundle.getJSONObject("facts") : null;
        } catch (Exception ignored) {
            return null;
        }
    }

    private String expectedSignal(String ruleKey) {
        if ("AUTHZ_CLIENT_CONTROLLED_IDENTITY".equals(ruleKey)) {
            return "client-controlled-identity";
        }
        if ("AUTHZ_MISSING_MUTATION_GUARD".equals(ruleKey)) {
            return "mutation-endpoint-without-authorization";
        }
        if ("AUTHZ_SENSITIVE_ENDPOINT_UNGUARDED".equals(ruleKey)) {
            return "sensitive-endpoint-without-authorization";
        }
        return "";
    }

    private String reasonCode(String ruleKey) {
        if ("AUTHZ_CLIENT_CONTROLLED_IDENTITY".equals(ruleKey)) {
            return "AUTHZ_CLIENT_CONTROLLED_IDENTITY_CONFIRMED";
        }
        if ("AUTHZ_MISSING_MUTATION_GUARD".equals(ruleKey)) {
            return "AUTHZ_MISSING_MUTATION_GUARD_CONFIRMED";
        }
        if ("AUTHZ_SENSITIVE_ENDPOINT_UNGUARDED".equals(ruleKey)) {
            return "AUTHZ_SENSITIVE_ENDPOINT_UNGUARDED_CONFIRMED";
        }
        return "AUTHZ_SIMPLE_RULE_CONFIRMED";
    }

    private Map<String, Object> baseFacts(SecurityAgentCandidate candidate, JSONObject facts) {
        Map<String, Object> resultFacts = new LinkedHashMap<String, Object>();
        resultFacts.put("signal", facts.getString("signal"));
        resultFacts.put("ruleKey", candidate.getRuleKey());
        resultFacts.put("line", candidate.getLineNumber());
        return resultFacts;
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

    private List<Map<String, Object>> path(SecurityAgentCandidate candidate,
                                           JSONObject facts,
                                           String kind) {
        List<Map<String, Object>> path = new ArrayList<Map<String, Object>>();
        Map<String, Object> entry = new LinkedHashMap<String, Object>();
        entry.put("kind", kind);
        entry.put("filePath", candidate.getFilePath());
        entry.put("line", candidate.getLineNumber());
        entry.put("method", facts.getString("method"));
        entry.put("mapping", facts.getString("mapping"));
        path.add(entry);
        Integer sinkLine = facts.getInteger("sinkLine");
        if (sinkLine != null && sinkLine > 0 && sinkLine != candidate.getLineNumber()) {
            Map<String, Object> sink = new LinkedHashMap<String, Object>();
            sink.put("kind", "AUTHZ_SINK");
            sink.put("filePath", candidate.getFilePath());
            sink.put("line", sinkLine);
            sink.put("operation", facts.getString("detectedSink"));
            path.add(sink);
        }
        return path;
    }

    private List<String> limitations() {
        return Collections.singletonList("当前 V0 复核 Controller 或安全配置局部证据，不证明 Service 层全路径授权语义");
    }
}
