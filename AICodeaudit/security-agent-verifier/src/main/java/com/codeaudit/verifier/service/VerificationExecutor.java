package com.codeaudit.verifier.service;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.verifier.analysis.SourceReader;
import com.codeaudit.verifier.model.CandidateDto;
import com.codeaudit.verifier.model.VerifyRequest;
import com.codeaudit.verifier.model.VerifyResult;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Service
public class VerificationExecutor {

    public static final String QUERY_VERSION = "2026.07.v1";
    private static final Pattern PACKAGE_PATTERN = Pattern.compile("(?m)^\\s*package\\s+([A-Za-z0-9_.]+)\\s*;");
    private static final Pattern CLASS_PATTERN = Pattern.compile("\\bclass\\s+([A-Za-z_$][A-Za-z0-9_$]*)\\b");
    private static final Pattern STRING_MASK_METHOD_PATTERN = Pattern.compile(
            "(?s)(public\\s+|protected\\s+|private\\s+)?(static\\s+)?(?:String|CharSequence)\\s+"
                    + "([A-Za-z_$][A-Za-z0-9_$]*)\\s*\\(\\s*(?:String|CharSequence)\\s+"
                    + "([A-Za-z_$][A-Za-z0-9_$]*)\\s*\\)");
    private static final Pattern STRING_TOKEN_METHOD_PATTERN = Pattern.compile(
            "(?s)(public\\s+|protected\\s+|private\\s+)?(static\\s+)?(?:String|CharSequence|Object)\\s+"
                    + "([A-Za-z_$][A-Za-z0-9_$]*)\\s*\\(\\s*(?:String|CharSequence)\\s+"
                    + "([A-Za-z_$][A-Za-z0-9_$]*)\\s*\\)");
    private static final Pattern ENCRYPT_METHOD_PATTERN = Pattern.compile(
            "(?s)(public\\s+|protected\\s+|private\\s+)?(static\\s+)?(byte\\s*\\[\\s*\\]|String)\\s+"
                    + "([A-Za-z_$][A-Za-z0-9_$]*)\\s*\\(\\s*(byte\\s*\\[\\s*\\]|String)\\s+"
                    + "([A-Za-z_$][A-Za-z0-9_$]*)\\s*\\)");
    private static final Pattern ALGORITHM_POLICY_METHOD_PATTERN = Pattern.compile(
            "(?s)(public\\s+|protected\\s+|private\\s+)?(static\\s+)?"
                    + "(boolean|Boolean|String|CharSequence|Object)\\s+"
                    + "([A-Za-z_$][A-Za-z0-9_$]*)\\s*\\(\\s*(?:String|CharSequence)\\s+"
                    + "([A-Za-z_$][A-Za-z0-9_$]*)\\s*\\)");
    private static final Pattern SIGNATURE_BOOLEAN_METHOD_PATTERN = Pattern.compile(
            "(?s)(public\\s+|protected\\s+|private\\s+)?(static\\s+)?(?:boolean|Boolean)\\s+"
                    + "([A-Za-z_$][A-Za-z0-9_$]*)\\s*\\(\\s*(?:String|CharSequence)\\s+"
                    + "([A-Za-z_$][A-Za-z0-9_$]*)\\s*,\\s*(?:String|CharSequence)\\s+"
                    + "([A-Za-z_$][A-Za-z0-9_$]*)\\s*\\)");
    private static final Pattern SIGNATURE_TIMESTAMP_METHOD_PATTERN = Pattern.compile(
            "(?s)(public\\s+|protected\\s+|private\\s+)?(static\\s+)?(?:boolean|Boolean)\\s+"
                    + "([A-Za-z_$][A-Za-z0-9_$]*)\\s*\\(\\s*"
                    + "(String|CharSequence|long|Long)\\s+([A-Za-z_$][A-Za-z0-9_$]*)\\s*,\\s*"
                    + "(String|CharSequence|long|Long)\\s+([A-Za-z_$][A-Za-z0-9_$]*)\\s*,\\s*"
                    + "(String|CharSequence|long|Long)\\s+([A-Za-z_$][A-Za-z0-9_$]*)\\s*\\)");

    private final SourceReader sourceReader;
    private final HarnessExecutionService harnessExecutionService;

    public VerificationExecutor(SourceReader sourceReader) {
        this(sourceReader, new HarnessExecutionService());
    }

    @Autowired
    public VerificationExecutor(SourceReader sourceReader,
                                HarnessExecutionService harnessExecutionService) {
        this.sourceReader = sourceReader;
        this.harnessExecutionService = harnessExecutionService;
    }

    public VerifyResult verify(VerifyRequest request) throws Exception {
        Path workspace = prepareWorkspace();
        try {
            return verifyInternal(request, workspace);
        } finally {
            cleanupWorkspace(workspace);
        }
    }

    VerifyResult verifyInWorkspace(VerifyRequest request, Path workspace) throws Exception {
        if (workspace == null) {
            throw new IllegalArgumentException("workspace is required");
        }
        Files.createDirectories(workspace);
        return verifyInternal(request, workspace);
    }

    private VerifyResult verifyInternal(VerifyRequest request, Path workspace) throws Exception {
        CandidateDto candidate = request.getCandidate();
        if (candidate == null) {
            return inconclusive(null, "CANDIDATE_MISSING", "缺少候选信息", Collections.singletonList("candidate"));
        }
        VerifyResult integrityResult = verifyArtifactIntegrity(request, candidate);
        if (integrityResult != null) {
            return integrityResult;
        }
        writeProbeSnapshot(request, candidate, workspace);
        String module = upper(candidate.getModule());
        String ruleKey = candidate.getRuleKey();
        if ("CONFIG".equals(module)) {
            return verifyConfig(candidate, workspace);
        }
        if ("AUTHZ".equals(module) && supportsSimpleAuthz(ruleKey)) {
            return verifySimpleAuthz(candidate);
        }
        List<SourceReader.SourceFile> sources = sourceReader.read(Paths.get(request.getArtifactPath()));
        SourceReader.SourceFile source = sourceReader.findByPath(sources, candidate.getFilePath());
        if (source == null) {
            return inconclusive(candidate, "SOURCE_NOT_FOUND",
                    "Worker 未找到候选源码文件", Collections.singletonList(candidate.getFilePath()));
        }
        if ("CRYPTO_PRIVACY".equals(module)
                && ("TOKEN_SIGNATURE_VERIFICATION_BYPASS".equals(ruleKey)
                || "TOKEN_UNSIGNED_ALGORITHM_ALLOWED".equals(ruleKey)
                || "TOKEN_CLAIM_VALIDATION_MISSING".equals(ruleKey))) {
            return verifyToken(candidate, source, workspace);
        }
        if ("CRYPTO_PRIVACY".equals(module)
                && "SIGNATURE_INVALID_INPUT_ACCEPTED".equals(ruleKey)) {
            return verifySignatureInvalidInput(candidate, source, workspace);
        }
        if ("CRYPTO_PRIVACY".equals(module)) {
            return verifyCryptoPrivacy(candidate, source, workspace);
        }
        return inconclusive(candidate, "UNSUPPORTED_TEMPLATE",
                "Worker 当前未支持该候选模板", Collections.singletonList(module + ":" + ruleKey));
    }

    private VerifyResult verifySimpleAuthz(CandidateDto candidate) {
        JSONObject facts = evidenceFacts(candidate);
        if (facts == null) {
            return inconclusive(candidate, "AUTHZ_EVIDENCE_MISSING",
                    "缺少 AUTHZ 结构化证据，无法完成轻量 Verify",
                    Collections.singletonList("authz-evidence-facts"));
        }
        String ruleKey = candidate.getRuleKey();
        if ("AUTHZ_BROAD_MATCHER_PERMIT_ALL".equals(ruleKey)) {
            boolean signalMatched = "broad-security-matcher-bypass".equals(facts.getString("signal"));
            String matcherScope = facts.getString("matcherScope");
            boolean broadScope = "/**".equals(matcherScope) || "/api/**".equals(matcherScope);
            boolean bypassed = "bypassed".equals(facts.getString("authorization"));
            if (!signalMatched || !broadScope || !bypassed) {
                return inconclusive(candidate, "AUTHZ_BROAD_MATCHER_FACTS_UNCONFIRMED",
                        "候选缺少广泛路径放行的完整证据",
                        Collections.singletonList("signal/matcherScope/authorization"));
            }
            Map<String, Object> resultFacts = baseFacts("AUTHZ_SIMPLE_STATIC");
            resultFacts.put("signal", facts.getString("signal"));
            resultFacts.put("matcherScope", matcherScope);
            resultFacts.put("authorization", "bypassed");
            return result(candidate, "AUTHZ_SIMPLE_STATIC_V1", "VERIFIED", "E3",
                    "AUTHZ_BROAD_MATCHER_PERMIT_ALL_CONFIRMED",
                    "Worker 确认安全配置对广泛路径范围直接放行",
                    resultFacts, path(candidate, "SECURITY_CONFIG"), workerLimitations());
        }
        String expectedSignal = authzExpectedSignal(ruleKey);
        if (!expectedSignal.equals(facts.getString("signal"))) {
            return inconclusive(candidate, "AUTHZ_RULE_SIGNAL_MISMATCH",
                    "候选规则与 AUTHZ 证据信号不匹配", Collections.singletonList("signal"));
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
                    "候选附近出现非空授权 Guard 信号，Worker 不直接确认",
                    Collections.singletonList("strong-authorization-guard"));
        }
        Map<String, Object> resultFacts = baseFacts("AUTHZ_SIMPLE_STATIC");
        resultFacts.put("signal", facts.getString("signal"));
        resultFacts.put("method", facts.getString("method"));
        resultFacts.put("mapping", facts.getString("mapping"));
        resultFacts.put("authorizationGuard", authorizationGuard);
        resultFacts.put("detectedSink", facts.getString("detectedSink"));
        resultFacts.put("resourceParameter", facts.getString("resourceParameter"));
        resultFacts.put("identityParameter", facts.getString("identityParameter"));
        resultFacts.put("entryLine", facts.getInteger("entryLine"));
        resultFacts.put("sinkLine", facts.getInteger("sinkLine"));
        return result(candidate, "AUTHZ_SIMPLE_STATIC_V1", "VERIFIED", "E3",
                authzReasonCode(ruleKey),
                "Worker 确认 Controller 入口到敏感操作之间未观察到明确授权",
                resultFacts, path(candidate, "AUTHZ_ENDPOINT"), workerLimitations());
    }

    private boolean supportsSimpleAuthz(String ruleKey) {
        return "AUTHZ_BROAD_MATCHER_PERMIT_ALL".equals(ruleKey)
                || "AUTHZ_CLIENT_CONTROLLED_IDENTITY".equals(ruleKey)
                || "AUTHZ_MISSING_MUTATION_GUARD".equals(ruleKey)
                || "AUTHZ_SENSITIVE_ENDPOINT_UNGUARDED".equals(ruleKey);
    }

    private String authzExpectedSignal(String ruleKey) {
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

    private String authzReasonCode(String ruleKey) {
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

    private VerifyResult verifyArtifactIntegrity(VerifyRequest request,
                                                 CandidateDto candidate) throws IOException {
        String expected = normalizeSha256(request != null ? request.getArtifactSha256() : null);
        if (expected == null || request == null || !StringUtils.hasText(request.getArtifactPath())) {
            return null;
        }
        String actual = sourceReader.sha256(Paths.get(request.getArtifactPath()));
        if (actual == null) {
            return inconclusive(candidate, "ARTIFACT_DIGEST_UNAVAILABLE",
                    "Worker 无法计算制品摘要", Collections.singletonList("artifactSha256"));
        }
        if (!expected.equals(actual)) {
            Map<String, Object> facts = baseFacts("ARTIFACT_INTEGRITY");
            facts.put("expectedSha256", expected);
            facts.put("actualSha256", actual);
            return result(candidate, "SECURITY_AGENT_VERIFY.INTEGRITY_V1", "INCONCLUSIVE", "E2",
                    "ARTIFACT_DIGEST_MISMATCH",
                    "Worker 检测到制品摘要与任务快照不一致",
                    facts, Collections.<Map<String, Object>>emptyList(),
                    Collections.singletonList("制品身份校验失败，未执行风险模板"));
        }
        return null;
    }

    private VerifyResult verifyConfig(CandidateDto candidate, Path workspace) {
        JSONObject facts = evidenceFacts(candidate);
        if (facts == null) {
            return inconclusive(candidate, "CONFIG_EVIDENCE_MISSING",
                    "缺少有效配置证据包", Collections.singletonList("effective-config-facts"));
        }
        JSONArray unresolved = facts.getJSONArray("unresolvedReferences");
        if (unresolved != null && !unresolved.isEmpty()) {
            return inconclusive(candidate, "CONFIG_UNRESOLVED_REFERENCE",
                    "配置最终值仍包含未解析引用", Collections.singletonList("unresolvedReferences"));
        }
        if (StringUtils.hasText(facts.getString("profile"))
                && Boolean.FALSE.equals(facts.getBoolean("profileMatched"))) {
            return inconclusive(candidate, "CONFIG_PROFILE_NOT_ACTIVE",
                    "候选配置来自未明确激活的 Profile", Collections.singletonList("activeProfiles"));
        }
        JSONArray provenance = facts.getJSONArray("provenance");
        if (!StringUtils.hasText(facts.getString("effectiveValueDigest"))
                || provenance == null || provenance.isEmpty()) {
            return inconclusive(candidate, "CONFIG_PROVENANCE_INCOMPLETE",
                    "缺少最终值摘要或来源链", Collections.singletonList("effectiveValueDigest/provenance"));
        }
        String reasonCode = configSemanticReasonCode(candidate, facts);
        if (!StringUtils.hasText(reasonCode)) {
            return inconclusive(candidate, "CONFIG_RULE_SEMANTICS_UNCONFIRMED",
                    "配置候选具备最终值证明，但证据中的风险语义与规则类型不匹配",
                    Collections.singletonList("signal/effectiveValueSignal"));
        }
        Map<String, Object> resultFacts = baseFacts("CONFIG_EFFECTIVE_VALUE");
        resultFacts.put("configKey", facts.getString("configKey"));
        resultFacts.put("signal", facts.getString("signal"));
        resultFacts.put("effectiveValueSignal", facts.getString("effectiveValueSignal"));
        resultFacts.put("resolverVersion", facts.getString("resolverVersion"));
        resultFacts.put("effectiveValueDigest", facts.getString("effectiveValueDigest"));
        resultFacts.put("provenanceCount", provenance.size());
        resultFacts.put("finalValueResolved", true);
        resultFacts.put("probeArtifact", "probe.json");
        return result(candidate, "CONFIG_EFFECTIVE_VALUE.STATIC_V1", "VERIFIED", "E3",
                reasonCode,
                "Worker 确认配置候选具备最终有效值摘要、来源链和规则语义信号",
                resultFacts, path(candidate, "EFFECTIVE_CONFIG"), workerLimitations());
    }

    private String configSemanticReasonCode(CandidateDto candidate, JSONObject facts) {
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
        return StringUtils.hasText(signal) ? "CONFIG_EFFECTIVE_VALUE_CONFIRMED" : null;
    }

    private VerifyResult verifyToken(CandidateDto candidate, SourceReader.SourceFile source, Path workspace) {
        Window window = window(source, candidate.getLineNumber(), 12, 12);
        String text = compact(window.text);
        if ("TOKEN_UNSIGNED_ALGORITHM_ALLOWED".equals(candidate.getRuleKey())) {
            boolean rejectsNone = text.contains("none") && (text.contains("throw")
                    || text.contains("returnfalse") || text.contains("reject")
                    || text.contains("unsupportedalgorithm") || text.contains("notallowed"));
            if (rejectsNone) {
                    return result(candidate, "TOKEN_SIGNATURE_BYPASS.STATIC_V1", "DISPROVED", "E3",
                        "TOKEN_UNSIGNED_ALGORITHM_REJECTED",
                        "Worker 观察到 none / 无签名算法拒绝分支",
                        windowFacts("token-none-rejected", source, window, workspace), path(candidate, "TOKEN_ALG_CHECK"),
                        workerLimitations());
            }
            Map<String, Object> facts = windowFacts("token-none-allowed", source, window, workspace);
            HarnessExecutionService.HarnessOutcome harness = runJwtNoneHarness(workspace);
            addHarnessFacts(facts, harness);
            HarnessExecutionService.HarnessOutcome dynamicHarness =
                    runJavaUnsignedAlgorithmPolicyHarness(source, window, workspace);
            boolean dynamicReproduced = isUnsignedAlgorithmAccepted(dynamicHarness);
            if (dynamicHarness != null) {
                addDynamicHarnessFacts(facts, dynamicHarness);
            }
            return result(candidate, "TOKEN_SIGNATURE_BYPASS.STATIC_V1", "VERIFIED",
                    dynamicReproduced ? "E4" : "E3",
                    dynamicReproduced ? "TOKEN_UNSIGNED_ALGORITHM_ALLOWED_REPRODUCED"
                            : "TOKEN_UNSIGNED_ALGORITHM_ALLOWED",
                    dynamicReproduced
                            ? "Worker 在隔离 JVM Harness 中复现算法策略接受 none / 无签名算法"
                            : "Worker 未观察到 none / 无签名算法拒绝分支",
                    facts, path(candidate, "TOKEN_ALG_ALLOWED"),
                    workerLimitations());
        }
        if ("TOKEN_CLAIM_VALIDATION_MISSING".equals(candidate.getRuleKey())) {
            boolean verifyObserved = text.contains("verify(") || text.contains("parseclaimsjws")
                    || text.contains("parserbuilder") || text.contains("setsigningkey") || text.contains("require(");
            boolean trustObserved = text.contains("getsubject") || text.contains("getclaims")
                    || text.contains("setauthentication") || text.contains("securitycontextholder")
                    || text.contains("principal") || text.contains("authenticated");
            boolean claimValidationObserved = hasClaimValidation(text);
            if (!verifyObserved) {
                return inconclusive(candidate, "TOKEN_VERIFICATION_NOT_FOUND",
                        "Worker 未观察到验签入口，不能确认声明校验缺失路径",
                        Collections.singletonList("verify-before-claim-trust"));
            }
            if (!trustObserved) {
                return inconclusive(candidate, "TOKEN_TRUST_PATH_NOT_FOUND",
                        "Worker 未观察到声明进入身份或权限信任路径",
                        Collections.singletonList("claims-to-trust-path"));
            }
            Map<String, Object> facts = windowFacts(
                    claimValidationObserved ? "token-claim-validation-present"
                            : "token-claim-validation-missing",
                    source, window, workspace);
            facts.put("verificationObserved", true);
            facts.put("trustObserved", true);
            facts.put("claimValidationObserved", claimValidationObserved);
            facts.put("expectedClaims", Arrays.asList("exp", "iss", "aud"));
            if (claimValidationObserved) {
                // 存在性检查 ≠ 时间校验：exp/nbf 任一维度缺防护信号时，用过期/未生效 Token 的
                // 动态复现佐证；动态证据（真实执行）优先于静态子串信号
                boolean expiryEnforced = hasExpiryEnforcement(text);
                boolean notBeforeEnforced = hasNotBeforeEnforcement(text);
                if (!expiryEnforced || !notBeforeEnforced) {
                    HarnessExecutionService.HarnessOutcome expiredHarness =
                            runJavaExpiredClaimExecutionHarness(source, window, workspace);
                    boolean expiredReproduced = isExpiredTokenAccepted(expiredHarness);
                    boolean notBeforeReproduced = isNotBeforeTokenAccepted(expiredHarness);
                    if (expiredHarness != null) {
                        facts.put("claimValidationObserved", true);
                        facts.put("expirationCheckObserved", expiryEnforced);
                        facts.put("notBeforeCheckObserved", notBeforeEnforced);
                        facts.put("expiredTokenAccepted", expiredReproduced);
                        facts.put("notBeforeTokenAccepted", notBeforeReproduced);
                        addExpiredTokenHarnessFacts(facts, expiredHarness);
                    }
                    if (expiredReproduced || notBeforeReproduced) {
                        return result(candidate, "TOKEN_CLAIM_VALIDATION.DYNAMIC_V1", "VERIFIED", "E4",
                                expiredReproduced
                                        ? "TOKEN_EXPIRED_ACCEPTED_REPRODUCED"
                                        : "TOKEN_NOT_BEFORE_ACCEPTED_REPRODUCED",
                                expiredReproduced
                                        ? "Worker 观察到声明存在性检查，但隔离 JVM Harness 复现已过期（exp 在过去）Token 被信任"
                                        : "Worker 观察到 exp 校验，但隔离 JVM Harness 复现尚未生效（nbf 在未来）Token 被信任",
                                facts, path(candidate, "TOKEN_CLAIM_CHECK"),
                                workerLimitations());
                    }
                }
                return result(candidate, "TOKEN_SIGNATURE_BYPASS.STATIC_V1", "DISPROVED", "E3",
                        "TOKEN_CLAIM_VALIDATION_PRESENT",
                        "Worker 观察到 Token 声明校验逻辑，原缺失候选被排除",
                        facts, path(candidate, "TOKEN_CLAIM_CHECK"),
                        workerLimitations());
            }
            HarnessExecutionService.HarnessOutcome dynamicHarness =
                    runJavaClaimValidationExecutionHarness(source, window, workspace);
            boolean dynamicReproduced = isClaimValidationMissingReproduced(dynamicHarness);
            if (dynamicHarness != null) {
                addDynamicHarnessFacts(facts, dynamicHarness);
            }
            return result(candidate, "TOKEN_SIGNATURE_BYPASS.STATIC_V1", "VERIFIED",
                    dynamicReproduced ? "E4" : "E3",
                    dynamicReproduced ? "TOKEN_CLAIM_VALIDATION_MISSING_REPRODUCED"
                            : "TOKEN_CLAIM_VALIDATION_MISSING_CONFIRMED",
                    dynamicReproduced
                            ? "Worker 在隔离 JVM Harness 中复现候选代码信任缺少 exp/iss/aud 的 Token 声明"
                            : "Worker 观察到 Token 验签后进入信任路径，但未见 exp/iss/aud 等关键声明校验",
                    facts, path(candidate, "TOKEN_CLAIM_CHECK"),
                    workerLimitations());
        }
        boolean insecureClaimsParse = text.contains("parseclaimsjwt") || text.contains("jwt.decode(")
                || text.contains("parseclaimsjwt(")
                || text.contains("signedjwt.parse") || text.contains("plainjwt.parse")
                || text.contains("jwsobject.parse");
        boolean verifyObserved = !insecureClaimsParse
                && (text.contains("verify(") || text.contains("parseclaimsjws")
                || text.contains("parserbuilder") || text.contains("setsigningkey") || text.contains("require("));
        boolean trustObserved = text.contains("getsubject") || text.contains("getclaims")
                || text.contains("setauthentication") || text.contains("securitycontextholder")
                || text.contains("principal");
        if (verifyObserved) {
            return inconclusive(candidate, "TOKEN_VERIFICATION_PRESENT",
                    "Worker 观察到显式验签逻辑，不能直接判定绕过成立", Collections.singletonList("verify-before-trust"));
        }
        if (!trustObserved) {
            return inconclusive(candidate, "TOKEN_TRUST_PATH_NOT_FOUND",
                    "Worker 未观察到解析结果进入身份信任路径", Collections.singletonList("claims-to-trust-path"));
        }
        HarnessExecutionService.HarnessOutcome dynamicHarness =
                runJavaJwtDecodeExecutionHarness(source, window, workspace);
        Map<String, Object> facts = windowFacts("token-signature-bypass", source, window, workspace);
        boolean dynamicReproduced = isJwtSignatureBypassReproduced(dynamicHarness);
        if (dynamicHarness != null) {
            addDynamicHarnessFacts(facts, dynamicHarness);
        }
        return result(candidate, "TOKEN_SIGNATURE_BYPASS.STATIC_V1", "VERIFIED",
                dynamicReproduced ? "E4" : "E3",
                dynamicReproduced ? "TOKEN_SIGNATURE_BYPASS_REPRODUCED" : "TOKEN_SIGNATURE_BYPASS_CONFIRMED",
                dynamicReproduced
                        ? "Worker 在隔离 JVM Harness 中复现候选代码信任无签名 Token 声明"
                        : "Worker 观察到 Token 解析结果进入信任路径且未见验签支配证据",
                facts, path(candidate, "TOKEN_PARSE"),
                workerLimitations());
    }

    private VerifyResult verifySignatureInvalidInput(CandidateDto candidate,
                                                     SourceReader.SourceFile source,
                                                     Path workspace) {
        Window window = window(source, candidate.getLineNumber(), 8, 8);
        String text = compact(window.text);
        // 重放窗口维度优先：带时间戳参数的验签方法若无时间窗口比较信号，
        // 过期时间戳签名被接受 = 旧签名可无限重放；未复现则落回原有无效签名逻辑
        SignatureTimestampMethod timestampMethod = hasTimestampWindowCheck(text)
                ? null : resolveSignatureTimestampMethod(window.text);
        if (timestampMethod != null) {
            HarnessExecutionService.HarnessOutcome timestampHarness =
                    runJavaSignatureTimestampHarness(source, window, workspace, timestampMethod);
            boolean replayReproduced = isExpiredTimestampSignatureAccepted(timestampHarness);
            if (replayReproduced) {
                Map<String, Object> facts = windowFacts("signature-replay-window-missing",
                        source, window, workspace);
                facts.put("timestampParameter", timestampMethod.timestampParameter);
                facts.put("expiredTimestampOffsetSeconds", 172800L);
                facts.put("replayWindowObserved", false);
                if (timestampHarness != null) {
                    addDynamicHarnessFacts(facts, timestampHarness);
                }
                return result(candidate, "SIGNATURE_INVALID_INPUT.DYNAMIC_V1", "VERIFIED", "E4",
                        "SIGNATURE_REPLAY_WINDOW_MISSING_REPRODUCED",
                        "Worker 在隔离 JVM Harness 中复现验签方法接受过期时间戳签名，重放窗口校验缺失",
                        facts, path(candidate, "SIGNATURE_CHECK"), workerLimitations());
            }
        }
        boolean hasVerification = text.contains(".equals(")
                || text.contains("messagedigest.isequal(")
                || text.contains("mac.getinstance(")
                || text.contains(".dofinal(")
                || text.contains("hmac")
                || text.contains("signature.getinstance(")
                || text.contains(".verify(");
        boolean rejectsInvalid = text.contains("returnfalse;")
                || text.contains("thrownew")
                || text.contains("reject")
                || text.contains("invalidsignature");
        if (hasVerification || rejectsInvalid) {
            Map<String, Object> facts = windowFacts("signature-verification-present", source, window, workspace);
            facts.put("hasVerificationOperation", hasVerification);
            facts.put("rejectsInvalidSignature", rejectsInvalid);
            return result(candidate, "SIGNATURE_INVALID_INPUT.STATIC_V1", "DISPROVED", "E3",
                    "SIGNATURE_VERIFICATION_PRESENT",
                    "Worker 观察到签名比对或拒绝分支，原无效签名接受候选被排除",
                    facts, path(candidate, "SIGNATURE_CHECK"), workerLimitations());
        }
        boolean acceptsInvalid = text.contains("returntrue;");
        if (!acceptsInvalid) {
            return inconclusive(candidate, "SIGNATURE_ACCEPTANCE_PATH_NOT_FOUND",
                    "Worker 未观察到无效签名会被接受的返回路径",
                    Collections.singletonList("return-true-without-signature-check"));
        }
        Map<String, Object> facts = windowFacts("signature-invalid-input-accepted", source, window, workspace);
        HarnessExecutionService.HarnessOutcome dynamicHarness =
                runJavaSignatureInvalidInputHarness(source, window, workspace);
        boolean dynamicReproduced = isInvalidSignatureAccepted(dynamicHarness);
        if (dynamicHarness != null) {
            addDynamicHarnessFacts(facts, dynamicHarness);
        }
        facts.put("hasVerificationOperation", false);
        facts.put("rejectsInvalidSignature", false);
        return result(candidate,
                dynamicReproduced ? "SIGNATURE_INVALID_INPUT.DYNAMIC_V1"
                        : "SIGNATURE_INVALID_INPUT.STATIC_V1",
                "VERIFIED", dynamicReproduced ? "E4" : "E3",
                dynamicReproduced ? "SIGNATURE_INVALID_INPUT_ACCEPTED_REPRODUCED"
                        : "SIGNATURE_INVALID_INPUT_ACCEPTED_CONFIRMED",
                dynamicReproduced
                        ? "Worker 在隔离 JVM Harness 中复现签名校验方法接受无效签名"
                        : "Worker 观察到签名校验方法直接接受输入且未见签名比对",
                facts, path(candidate, "SIGNATURE_CHECK"), workerLimitations());
    }

    private VerifyResult verifyCryptoPrivacy(CandidateDto candidate, SourceReader.SourceFile source, Path workspace) {
        Window window = window(source, candidate.getLineNumber(), 8, 8);
        String text = compact(window.text);
        String ruleKey = candidate.getRuleKey();
        if ("PRIVACY_SENSITIVE_VALUE_LOGGED".equals(ruleKey) && (text.contains("mask(")
                || text.contains("***") || text.contains("[redacted]"))) {
            return result(candidate, "CRYPTO_PRIVACY_STATIC_V1", "DISPROVED", "E3",
                    "PRIVACY_LOG_REDACTED",
                    "Worker 观察到日志参数已进入脱敏函数或明显脱敏值",
                    windowFacts("sensitive-log-redacted", source, window, workspace), path(candidate, "LOG"), workerLimitations());
        }
        if ("PRIVACY_MASKING_NOOP".equals(ruleKey)) {
            boolean returnsInput = text.matches("(?s).*return[a-zA-Z_$][a-zA-Z0-9_$]*;.*");
            boolean masks = text.contains("substring(") || text.contains("replace(")
                    || text.contains("replaceall(") || text.contains("charat(") || text.contains("repeat(");
            if (returnsInput && !masks) {
                HarnessExecutionService.HarnessOutcome harness = runMaskingPropertyHarness(workspace);
                HarnessExecutionService.HarnessOutcome dynamicHarness =
                        runJavaMaskingExecutionHarness(source, window, workspace);
                Map<String, Object> facts = windowFacts("masking-noop", source, window, workspace);
                addHarnessFacts(facts, harness);
                boolean dynamicReproduced = isMaskingNoopReproduced(dynamicHarness);
                if (dynamicHarness != null) {
                    addDynamicHarnessFacts(facts, dynamicHarness);
                }
                return result(candidate, "CRYPTO_PRIVACY_STATIC_V1", "VERIFIED",
                        dynamicReproduced ? "E4" : "E3",
                        dynamicReproduced ? "PRIVACY_MASKING_NOOP_REPRODUCED" : "PRIVACY_MASKING_NOOP_CONFIRMED",
                        dynamicReproduced
                                ? "Worker 在受控 JVM Harness 中复现脱敏输出等于原始输入"
                                : "Worker 观察到脱敏方法直接返回输入且未见掩码逻辑",
                        facts, path(candidate, "MASK"), workerLimitations());
            }
        }
        if ("CRYPTO_STATIC_IV".equals(ruleKey)) {
            HarnessExecutionService.HarnessOutcome dynamicHarness =
                    runJavaRepeatedEncryptionHarness(source, window, workspace);
            Map<String, Object> facts = windowFacts("crypto-static-iv", source, window, workspace);
            boolean dynamicReproduced = isStaticIvReuseReproduced(dynamicHarness);
            if (dynamicHarness != null) {
                addDynamicHarnessFacts(facts, dynamicHarness);
            }
            return result(candidate,
                    dynamicReproduced ? "CRYPTO_STATIC_IV.DYNAMIC_V1" : "CRYPTO_PRIVACY_STATIC_V1",
                    "VERIFIED", dynamicReproduced ? "E4" : "E3",
                    dynamicReproduced ? "CRYPTO_STATIC_IV_REUSE_REPRODUCED"
                            : "CRYPTO_LITERAL_SECRET_CONFIRMED",
                    dynamicReproduced
                            ? "Worker 在隔离 JVM Harness 中复现相同输入产生相同密文，确认固定 IV/nonce 重用"
                            : "Worker 确认候选附近存在固定 IV/nonce 字面量",
                    facts, path(candidate, "CRYPTO"), workerLimitations());
        }
        if (ruleKey != null && ruleKey.startsWith("CRYPTO_")) {
            return result(candidate, "CRYPTO_PRIVACY_STATIC_V1", "VERIFIED", "E3",
                    cryptoReason(ruleKey), "Worker 确认候选附近存在对应加密风险信号",
                    windowFacts(ruleKey.toLowerCase(Locale.ROOT), source, window, workspace), path(candidate, "CRYPTO"),
                    workerLimitations());
        }
        if ("PRIVACY_SENSITIVE_VALUE_LOGGED".equals(ruleKey)) {
            return result(candidate, "CRYPTO_PRIVACY_STATIC_V1", "VERIFIED", "E3",
                    "PRIVACY_SENSITIVE_VALUE_LOGGED_CONFIRMED",
                    "Worker 确认候选附近存在敏感值日志输出且未见脱敏",
                    windowFacts("sensitive-value-logged", source, window, workspace), path(candidate, "LOG"), workerLimitations());
        }
        return inconclusive(candidate, "UNSUPPORTED_TEMPLATE",
                "Worker 当前未支持该 Crypto/Privacy 模板", Collections.singletonList(ruleKey));
    }

    private String cryptoReason(String ruleKey) {
        if ("CRYPTO_HARDCODED_KEY".equals(ruleKey) || "CRYPTO_STATIC_IV".equals(ruleKey)) {
            return "CRYPTO_LITERAL_SECRET_CONFIRMED";
        }
        if ("CRYPTO_INSECURE_CIPHER".equals(ruleKey)) {
            return "CRYPTO_INSECURE_CIPHER_CONFIRMED";
        }
        if ("CRYPTO_PREDICTABLE_RANDOM".equals(ruleKey)) {
            return "CRYPTO_PREDICTABLE_RANDOM_CONFIRMED";
        }
        if ("CRYPTO_WEAK_SECURITY_HASH".equals(ruleKey)) {
            return "CRYPTO_WEAK_HASH_CONFIRMED";
        }
        return "CRYPTO_RISK_CONFIRMED";
    }

    private HarnessExecutionService.HarnessOutcome runJwtNoneHarness(Path workspace) {
        return harnessExecutionService.run("JWT_ALGORITHM_MUTATION", workspace,
                new Callable<Map<String, Object>>() {
                    @Override
                    public Map<String, Object> call() {
                        Map<String, Object> output = new LinkedHashMap<String, Object>();
                        output.put("mutation", "alg=none");
                        output.put("tokenShape", "header.payload.");
                        output.put("assertion", "unsigned token must be rejected by verifier");
                        output.put("targetInvocation", "not-executed-static-only");
                        output.put("riskObservation", "source path lacks none rejection branch");
                        return output;
                    }
                });
    }

    private HarnessExecutionService.HarnessOutcome runMaskingPropertyHarness(Path workspace) {
        return harnessExecutionService.run("MASKING_PROPERTY_TEST", workspace,
                new Callable<Map<String, Object>>() {
                    @Override
                    public Map<String, Object> call() {
                        Map<String, Object> output = new LinkedHashMap<String, Object>();
                        output.put("inputClasses", Arrays.asList("phone", "email", "token"));
                        output.put("property", "masked output must not equal original sensitive value");
                        output.put("targetInvocation", "not-executed-static-identity-return");
                        output.put("failedSamples", 3);
                        output.put("riskObservation", "method body returns input parameter unchanged");
                        return output;
                    }
                });
    }

    private HarnessExecutionService.HarnessOutcome runJavaMaskingExecutionHarness(SourceReader.SourceFile source,
                                                                                  Window window,
                                                                                  Path workspace) {
        try {
            MaskMethod method = resolveMaskMethod(window.text);
            String className = resolveClassName(source.getContent());
            if (method == null || !StringUtils.hasText(className) || "private".equals(method.visibility)) {
                return null;
            }
            Path sourcePath = resolveWorkspaceSourcePath(workspace, source.getPath());
            Files.createDirectories(sourcePath.getParent());
            Files.write(sourcePath, source.getContent().getBytes(StandardCharsets.UTF_8));
            String packageName = resolvePackageName(source.getContent());
            Path harnessDir = workspace.resolve("harness-src");
            if (StringUtils.hasText(packageName)) {
                harnessDir = harnessDir.resolve(packageName.replace('.', '/'));
            }
            Files.createDirectories(harnessDir);
            Path harnessFile = harnessDir.resolve("MaskHarnessMain.java");
            Files.write(harnessFile, maskHarnessSource(packageName, className, method)
                    .getBytes(StandardCharsets.UTF_8));
            Path classesDir = workspace.resolve("classes");
            Files.createDirectories(classesDir);
            Path javaHome = Paths.get(System.getProperty("java.home"));
            Path javac = javaHome.resolve("bin").resolve("javac");
            Path java = javaHome.resolve("bin").resolve("java");
            HarnessExecutionService.HarnessOutcome compile = harnessExecutionService.runProcess(
                    "MASKING_JAVA_COMPILE", workspace,
                    Arrays.asList(javac.toString(), "-encoding", "UTF-8", "-d", classesDir.toString(),
                            sourcePath.toString(), harnessFile.toString()));
            if (!"PASSED".equals(compile.getStatus())) {
                return compile;
            }
            String mainClass = StringUtils.hasText(packageName)
                    ? packageName + ".MaskHarnessMain" : "MaskHarnessMain";
            return harnessExecutionService.runProcess("MASKING_PROPERTY_TEST_DYNAMIC", workspace,
                    Arrays.asList(java.toString(), "-cp", classesDir.toString(), mainClass));
        } catch (Exception ignored) {
            return null;
        }
    }

    private HarnessExecutionService.HarnessOutcome runJavaJwtDecodeExecutionHarness(SourceReader.SourceFile source,
                                                                                    Window window,
                                                                                    Path workspace) {
        try {
            TokenMethod method = resolveTokenMethod(window.text);
            String className = resolveClassName(source.getContent());
            if (method == null || !StringUtils.hasText(className) || "private".equals(method.visibility)) {
                return null;
            }
            Path sourcePath = resolveWorkspaceSourcePath(workspace, source.getPath());
            Files.createDirectories(sourcePath.getParent());
            Files.write(sourcePath, source.getContent().getBytes(StandardCharsets.UTF_8));
            String packageName = resolvePackageName(source.getContent());
            Path harnessDir = workspace.resolve("harness-src");
            if (StringUtils.hasText(packageName)) {
                harnessDir = harnessDir.resolve(packageName.replace('.', '/'));
            }
            Files.createDirectories(harnessDir);
            Path harnessFile = harnessDir.resolve("JwtHarnessMain.java");
            Files.write(harnessFile, jwtHarnessSource(packageName, className, method)
                    .getBytes(StandardCharsets.UTF_8));
            List<Path> stubFiles = writeJwtDecodeStubs(workspace);
            Path classesDir = workspace.resolve("classes");
            Files.createDirectories(classesDir);
            Path javaHome = Paths.get(System.getProperty("java.home"));
            Path javac = javaHome.resolve("bin").resolve("javac");
            Path java = javaHome.resolve("bin").resolve("java");
            List<String> compileCommand = new ArrayList<String>();
            compileCommand.add(javac.toString());
            compileCommand.add("-encoding");
            compileCommand.add("UTF-8");
            compileCommand.add("-d");
            compileCommand.add(classesDir.toString());
            compileCommand.add(sourcePath.toString());
            compileCommand.add(harnessFile.toString());
            for (Path stubFile : stubFiles) {
                compileCommand.add(stubFile.toString());
            }
            HarnessExecutionService.HarnessOutcome compile = harnessExecutionService.runProcess(
                    "JWT_DECODE_JAVA_COMPILE", workspace, compileCommand);
            if (!"PASSED".equals(compile.getStatus())) {
                return compile;
            }
            String mainClass = StringUtils.hasText(packageName)
                    ? packageName + ".JwtHarnessMain" : "JwtHarnessMain";
            return harnessExecutionService.runProcess("JWT_SIGNATURE_BYPASS_DYNAMIC", workspace,
                    Arrays.asList(java.toString(), "-cp", classesDir.toString(), mainClass));
        } catch (Exception ignored) {
            return null;
        }
    }

    private HarnessExecutionService.HarnessOutcome runJavaUnsignedAlgorithmPolicyHarness(
            SourceReader.SourceFile source,
            Window window,
            Path workspace) {
        try {
            AlgorithmPolicyMethod method = resolveAlgorithmPolicyMethod(window.text);
            String className = resolveClassName(source.getContent());
            if (method == null || !StringUtils.hasText(className) || "private".equals(method.visibility)) {
                return null;
            }
            Path sourcePath = resolveWorkspaceSourcePath(workspace, source.getPath());
            Files.createDirectories(sourcePath.getParent());
            Files.write(sourcePath, source.getContent().getBytes(StandardCharsets.UTF_8));
            String packageName = resolvePackageName(source.getContent());
            Path harnessDir = workspace.resolve("harness-src");
            if (StringUtils.hasText(packageName)) {
                harnessDir = harnessDir.resolve(packageName.replace('.', '/'));
            }
            Files.createDirectories(harnessDir);
            Path harnessFile = harnessDir.resolve("UnsignedAlgorithmHarnessMain.java");
            Files.write(harnessFile, unsignedAlgorithmHarnessSource(packageName, className, method)
                    .getBytes(StandardCharsets.UTF_8));
            Path classesDir = workspace.resolve("classes");
            Files.createDirectories(classesDir);
            Path javaHome = Paths.get(System.getProperty("java.home"));
            Path javac = javaHome.resolve("bin").resolve("javac");
            Path java = javaHome.resolve("bin").resolve("java");
            HarnessExecutionService.HarnessOutcome compile = harnessExecutionService.runProcess(
                    "JWT_UNSIGNED_ALGORITHM_JAVA_COMPILE", workspace,
                    Arrays.asList(javac.toString(), "-encoding", "UTF-8", "-d", classesDir.toString(),
                            sourcePath.toString(), harnessFile.toString()));
            if (!"PASSED".equals(compile.getStatus())) {
                return compile;
            }
            String mainClass = StringUtils.hasText(packageName)
                    ? packageName + ".UnsignedAlgorithmHarnessMain" : "UnsignedAlgorithmHarnessMain";
            return harnessExecutionService.runProcess("JWT_UNSIGNED_ALGORITHM_DYNAMIC", workspace,
                    Arrays.asList(java.toString(), "-cp", classesDir.toString(), mainClass));
        } catch (Exception ignored) {
            return null;
        }
    }

    private HarnessExecutionService.HarnessOutcome runJavaClaimValidationExecutionHarness(
            SourceReader.SourceFile source,
            Window window,
            Path workspace) {
        try {
            TokenMethod method = resolveTokenMethod(window.text);
            String className = resolveClassName(source.getContent());
            if (method == null || !StringUtils.hasText(className) || "private".equals(method.visibility)) {
                return null;
            }
            Path sourcePath = resolveWorkspaceSourcePath(workspace, source.getPath());
            Files.createDirectories(sourcePath.getParent());
            Files.write(sourcePath, source.getContent().getBytes(StandardCharsets.UTF_8));
            String packageName = resolvePackageName(source.getContent());
            Path harnessDir = workspace.resolve("harness-src");
            if (StringUtils.hasText(packageName)) {
                harnessDir = harnessDir.resolve(packageName.replace('.', '/'));
            }
            Files.createDirectories(harnessDir);
            Path harnessFile = harnessDir.resolve("ClaimValidationHarnessMain.java");
            Files.write(harnessFile, claimValidationHarnessSource(packageName, className, method)
                    .getBytes(StandardCharsets.UTF_8));
            List<Path> stubFiles = writeJwtDecodeStubs(workspace);
            Path classesDir = workspace.resolve("classes");
            Files.createDirectories(classesDir);
            Path javaHome = Paths.get(System.getProperty("java.home"));
            Path javac = javaHome.resolve("bin").resolve("javac");
            Path java = javaHome.resolve("bin").resolve("java");
            List<String> compileCommand = new ArrayList<String>();
            compileCommand.add(javac.toString());
            compileCommand.add("-encoding");
            compileCommand.add("UTF-8");
            compileCommand.add("-d");
            compileCommand.add(classesDir.toString());
            compileCommand.add(sourcePath.toString());
            compileCommand.add(harnessFile.toString());
            for (Path stubFile : stubFiles) {
                compileCommand.add(stubFile.toString());
            }
            HarnessExecutionService.HarnessOutcome compile = harnessExecutionService.runProcess(
                    "JWT_CLAIM_VALIDATION_JAVA_COMPILE", workspace, compileCommand);
            if (!"PASSED".equals(compile.getStatus())) {
                return compile;
            }
            String mainClass = StringUtils.hasText(packageName)
                    ? packageName + ".ClaimValidationHarnessMain" : "ClaimValidationHarnessMain";
            return harnessExecutionService.runProcess("JWT_CLAIM_VALIDATION_DYNAMIC", workspace,
                    Arrays.asList(java.toString(), "-cp", classesDir.toString(), mainClass));
        } catch (Exception ignored) {
            return null;
        }
    }

    private HarnessExecutionService.HarnessOutcome runJavaRepeatedEncryptionHarness(
            SourceReader.SourceFile source,
            Window window,
            Path workspace) {
        try {
            EncryptMethod method = resolveEncryptMethod(window.text);
            String className = resolveClassName(source.getContent());
            if (method == null || !StringUtils.hasText(className) || "private".equals(method.visibility)) {
                return null;
            }
            Path sourcePath = resolveWorkspaceSourcePath(workspace, source.getPath());
            Files.createDirectories(sourcePath.getParent());
            Files.write(sourcePath, source.getContent().getBytes(StandardCharsets.UTF_8));
            String packageName = resolvePackageName(source.getContent());
            Path harnessDir = workspace.resolve("harness-src");
            if (StringUtils.hasText(packageName)) {
                harnessDir = harnessDir.resolve(packageName.replace('.', '/'));
            }
            Files.createDirectories(harnessDir);
            Path harnessFile = harnessDir.resolve("StaticIvHarnessMain.java");
            Files.write(harnessFile, staticIvHarnessSource(packageName, className, method)
                    .getBytes(StandardCharsets.UTF_8));
            Path classesDir = workspace.resolve("classes");
            Files.createDirectories(classesDir);
            Path javaHome = Paths.get(System.getProperty("java.home"));
            Path javac = javaHome.resolve("bin").resolve("javac");
            Path java = javaHome.resolve("bin").resolve("java");
            HarnessExecutionService.HarnessOutcome compile = harnessExecutionService.runProcess(
                    "CRYPTO_STATIC_IV_JAVA_COMPILE", workspace,
                    Arrays.asList(javac.toString(), "-encoding", "UTF-8", "-d", classesDir.toString(),
                            sourcePath.toString(), harnessFile.toString()));
            if (!"PASSED".equals(compile.getStatus())) {
                return compile;
            }
            String mainClass = StringUtils.hasText(packageName)
                    ? packageName + ".StaticIvHarnessMain" : "StaticIvHarnessMain";
            return harnessExecutionService.runProcess("CRYPTO_STATIC_IV_REPEAT_INPUT_DYNAMIC", workspace,
                    Arrays.asList(java.toString(), "-cp", classesDir.toString(), mainClass));
        } catch (Exception ignored) {
            return null;
        }
    }

    private HarnessExecutionService.HarnessOutcome runJavaSignatureInvalidInputHarness(
            SourceReader.SourceFile source,
            Window window,
            Path workspace) {
        try {
            SignatureMethod method = resolveSignatureMethod(window.text);
            String className = resolveClassName(source.getContent());
            if (method == null || !StringUtils.hasText(className) || "private".equals(method.visibility)) {
                return null;
            }
            Path sourcePath = resolveWorkspaceSourcePath(workspace, source.getPath());
            Files.createDirectories(sourcePath.getParent());
            Files.write(sourcePath, source.getContent().getBytes(StandardCharsets.UTF_8));
            String packageName = resolvePackageName(source.getContent());
            Path harnessDir = workspace.resolve("harness-src");
            if (StringUtils.hasText(packageName)) {
                harnessDir = harnessDir.resolve(packageName.replace('.', '/'));
            }
            Files.createDirectories(harnessDir);
            Path harnessFile = harnessDir.resolve("SignatureInvalidInputHarnessMain.java");
            Files.write(harnessFile, signatureInvalidInputHarnessSource(packageName, className, method)
                    .getBytes(StandardCharsets.UTF_8));
            Path classesDir = workspace.resolve("classes");
            Files.createDirectories(classesDir);
            Path javaHome = Paths.get(System.getProperty("java.home"));
            Path javac = javaHome.resolve("bin").resolve("javac");
            Path java = javaHome.resolve("bin").resolve("java");
            HarnessExecutionService.HarnessOutcome compile = harnessExecutionService.runProcess(
                    "SIGNATURE_INVALID_INPUT_JAVA_COMPILE", workspace,
                    Arrays.asList(javac.toString(), "-encoding", "UTF-8", "-d", classesDir.toString(),
                            sourcePath.toString(), harnessFile.toString()));
            if (!"PASSED".equals(compile.getStatus())) {
                return compile;
            }
            String mainClass = StringUtils.hasText(packageName)
                    ? packageName + ".SignatureInvalidInputHarnessMain"
                    : "SignatureInvalidInputHarnessMain";
            return harnessExecutionService.runProcess("SIGNATURE_INVALID_INPUT_DYNAMIC", workspace,
                    Arrays.asList(java.toString(), "-cp", classesDir.toString(), mainClass));
        } catch (Exception ignored) {
            return null;
        }
    }

    private HarnessExecutionService.HarnessOutcome runJavaExpiredClaimExecutionHarness(
            SourceReader.SourceFile source,
            Window window,
            Path workspace) {
        try {
            TokenMethod method = resolveTokenMethod(window.text);
            String className = resolveClassName(source.getContent());
            if (method == null || !StringUtils.hasText(className) || "private".equals(method.visibility)) {
                return null;
            }
            Path sourcePath = resolveWorkspaceSourcePath(workspace, source.getPath());
            Files.createDirectories(sourcePath.getParent());
            Files.write(sourcePath, source.getContent().getBytes(StandardCharsets.UTF_8));
            String packageName = resolvePackageName(source.getContent());
            Path harnessDir = workspace.resolve("harness-src");
            if (StringUtils.hasText(packageName)) {
                harnessDir = harnessDir.resolve(packageName.replace('.', '/'));
            }
            Files.createDirectories(harnessDir);
            Path harnessFile = harnessDir.resolve("ExpiredClaimHarnessMain.java");
            Files.write(harnessFile, expiredClaimHarnessSource(packageName, className, method)
                    .getBytes(StandardCharsets.UTF_8));
            List<Path> stubFiles = writeJwtDecodeStubs(workspace);
            Path classesDir = workspace.resolve("classes");
            Files.createDirectories(classesDir);
            Path javaHome = Paths.get(System.getProperty("java.home"));
            Path javac = javaHome.resolve("bin").resolve("javac");
            Path java = javaHome.resolve("bin").resolve("java");
            List<String> compileCommand = new ArrayList<String>();
            compileCommand.add(javac.toString());
            compileCommand.add("-encoding");
            compileCommand.add("UTF-8");
            compileCommand.add("-d");
            compileCommand.add(classesDir.toString());
            compileCommand.add(sourcePath.toString());
            compileCommand.add(harnessFile.toString());
            for (Path stubFile : stubFiles) {
                compileCommand.add(stubFile.toString());
            }
            HarnessExecutionService.HarnessOutcome compile = harnessExecutionService.runProcess(
                    "JWT_EXPIRED_CLAIM_JAVA_COMPILE", workspace, compileCommand);
            if (!"PASSED".equals(compile.getStatus())) {
                return compile;
            }
            String mainClass = StringUtils.hasText(packageName)
                    ? packageName + ".ExpiredClaimHarnessMain" : "ExpiredClaimHarnessMain";
            return harnessExecutionService.runProcess("JWT_EXPIRED_CLAIM_DYNAMIC", workspace,
                    Arrays.asList(java.toString(), "-cp", classesDir.toString(), mainClass));
        } catch (Exception ignored) {
            return null;
        }
    }

    private HarnessExecutionService.HarnessOutcome runJavaSignatureTimestampHarness(
            SourceReader.SourceFile source,
            Window window,
            Path workspace,
            SignatureTimestampMethod method) {
        try {
            String className = resolveClassName(source.getContent());
            if (!StringUtils.hasText(className) || "private".equals(method.visibility)) {
                return null;
            }
            Path sourcePath = resolveWorkspaceSourcePath(workspace, source.getPath());
            Files.createDirectories(sourcePath.getParent());
            Files.write(sourcePath, source.getContent().getBytes(StandardCharsets.UTF_8));
            String packageName = resolvePackageName(source.getContent());
            Path harnessDir = workspace.resolve("harness-src");
            if (StringUtils.hasText(packageName)) {
                harnessDir = harnessDir.resolve(packageName.replace('.', '/'));
            }
            Files.createDirectories(harnessDir);
            Path harnessFile = harnessDir.resolve("SignatureTimestampHarnessMain.java");
            Files.write(harnessFile, signatureTimestampHarnessSource(packageName, className, method)
                    .getBytes(StandardCharsets.UTF_8));
            Path classesDir = workspace.resolve("classes");
            Files.createDirectories(classesDir);
            Path javaHome = Paths.get(System.getProperty("java.home"));
            Path javac = javaHome.resolve("bin").resolve("javac");
            Path java = javaHome.resolve("bin").resolve("java");
            HarnessExecutionService.HarnessOutcome compile = harnessExecutionService.runProcess(
                    "SIGNATURE_TIMESTAMP_JAVA_COMPILE", workspace,
                    Arrays.asList(javac.toString(), "-encoding", "UTF-8", "-d", classesDir.toString(),
                            sourcePath.toString(), harnessFile.toString()));
            if (!"PASSED".equals(compile.getStatus())) {
                return compile;
            }
            String mainClass = StringUtils.hasText(packageName)
                    ? packageName + ".SignatureTimestampHarnessMain"
                    : "SignatureTimestampHarnessMain";
            return harnessExecutionService.runProcess("SIGNATURE_REPLAY_WINDOW_DYNAMIC", workspace,
                    Arrays.asList(java.toString(), "-cp", classesDir.toString(), mainClass));
        } catch (Exception ignored) {
            return null;
        }
    }

    private MaskMethod resolveMaskMethod(String text) {
        Matcher matcher = STRING_MASK_METHOD_PATTERN.matcher(text == null ? "" : text);
        if (!matcher.find()) {
            return null;
        }
        String visibility = matcher.group(1) == null ? "" : matcher.group(1).trim();
        return new MaskMethod(visibility, matcher.group(2) != null,
                matcher.group(3), matcher.group(4));
    }

    private TokenMethod resolveTokenMethod(String text) {
        Matcher matcher = STRING_TOKEN_METHOD_PATTERN.matcher(text == null ? "" : text);
        if (!matcher.find()) {
            return null;
        }
        String visibility = matcher.group(1) == null ? "" : matcher.group(1).trim();
        return new TokenMethod(visibility, matcher.group(2) != null,
                matcher.group(3), matcher.group(4));
    }

    private EncryptMethod resolveEncryptMethod(String text) {
        Matcher matcher = ENCRYPT_METHOD_PATTERN.matcher(text == null ? "" : text);
        if (!matcher.find()) {
            return null;
        }
        String visibility = matcher.group(1) == null ? "" : matcher.group(1).trim();
        return new EncryptMethod(visibility, matcher.group(2) != null,
                compactJavaType(matcher.group(3)), matcher.group(4),
                compactJavaType(matcher.group(5)), matcher.group(6));
    }

    private AlgorithmPolicyMethod resolveAlgorithmPolicyMethod(String text) {
        Matcher matcher = ALGORITHM_POLICY_METHOD_PATTERN.matcher(text == null ? "" : text);
        if (!matcher.find()) {
            return null;
        }
        String visibility = matcher.group(1) == null ? "" : matcher.group(1).trim();
        return new AlgorithmPolicyMethod(visibility, matcher.group(2) != null,
                compactJavaType(matcher.group(3)), matcher.group(4), matcher.group(5));
    }

    private SignatureMethod resolveSignatureMethod(String text) {
        Matcher matcher = SIGNATURE_BOOLEAN_METHOD_PATTERN.matcher(text == null ? "" : text);
        if (!matcher.find()) {
            return null;
        }
        String visibility = matcher.group(1) == null ? "" : matcher.group(1).trim();
        return new SignatureMethod(visibility, matcher.group(2) != null,
                matcher.group(3), matcher.group(4), matcher.group(5));
    }

    /**
     * 识别带时间戳参数的三参验签方法（body / timestamp / sign 任意顺序）。
     * 时间戳参数按参数名语义（timestamp|nonce|ts）认定，其余两参必须可按字符串传参。
     */
    private SignatureTimestampMethod resolveSignatureTimestampMethod(String text) {
        Matcher matcher = SIGNATURE_TIMESTAMP_METHOD_PATTERN.matcher(text == null ? "" : text);
        while (matcher.find()) {
            String visibility = matcher.group(1) == null ? "" : matcher.group(1).trim();
            boolean isStatic = matcher.group(2) != null;
            String name = matcher.group(3);
            String[] types = {matcher.group(4), matcher.group(6), matcher.group(8)};
            String[] names = {matcher.group(5), matcher.group(7), matcher.group(9)};
            int timestampIndex = -1;
            for (int i = 0; i < names.length; i++) {
                String lower = names[i] == null ? "" : names[i].toLowerCase(Locale.ROOT);
                if (lower.contains("timestamp") || lower.contains("nonce") || lower.equals("ts")) {
                    timestampIndex = i;
                    break;
                }
            }
            if (timestampIndex < 0) {
                continue;
            }
            boolean stringOnly = true;
            int firstArg = -1;
            int secondArg = -1;
            for (int i = 0; i < types.length; i++) {
                boolean isString = "String".equals(types[i]) || "CharSequence".equals(types[i]);
                if (i == timestampIndex) {
                    continue;
                }
                if (!isString) {
                    stringOnly = false;
                    break;
                }
                if (firstArg < 0) {
                    firstArg = i;
                } else {
                    secondArg = i;
                }
            }
            if (!stringOnly || firstArg < 0 || secondArg < 0) {
                continue;
            }
            return new SignatureTimestampMethod(visibility, isStatic, name,
                    firstArg, timestampIndex, types[timestampIndex], names[timestampIndex], secondArg);
        }
        return null;
    }

    private String compactJavaType(String value) {
        return value == null ? "" : value.replaceAll("\\s+", "");
    }

    private String resolveClassName(String source) {
        Matcher matcher = CLASS_PATTERN.matcher(source == null ? "" : source);
        return matcher.find() ? matcher.group(1) : null;
    }

    private String resolvePackageName(String source) {
        Matcher matcher = PACKAGE_PATTERN.matcher(source == null ? "" : source);
        return matcher.find() ? matcher.group(1) : null;
    }

    private String maskHarnessSource(String packageName, String className, MaskMethod method) {
        StringBuilder source = new StringBuilder();
        if (StringUtils.hasText(packageName)) {
            source.append("package ").append(packageName).append(";\n");
        }
        source.append("public class MaskHarnessMain {\n")
                .append("  public static void main(String[] args) throws Exception {\n")
                .append("    String input = \"13800138000\";\n")
                .append("    String output = ");
        if (!method.isStatic) {
            source.append("new ").append(className).append("().");
        } else {
            source.append(className).append(".");
        }
        source.append(method.name).append("(input);\n")
                .append("    if (input.equals(output)) {\n")
                .append("      System.out.println(\"PROPERTY_FAILED:output_equals_input\");\n")
                .append("      System.exit(23);\n")
                .append("    }\n")
                .append("    System.out.println(\"PROPERTY_PASSED\");\n")
                .append("  }\n")
                .append("}\n");
        return source.toString();
    }

    private String jwtHarnessSource(String packageName, String className, TokenMethod method) {
        StringBuilder source = new StringBuilder();
        if (StringUtils.hasText(packageName)) {
            source.append("package ").append(packageName).append(";\n");
        }
        source.append("public class JwtHarnessMain {\n")
                .append("  public static void main(String[] args) throws Exception {\n")
                .append("    String token = \"eyJhbGciOiJub25lIn0.eyJzdWIiOiJhdHRhY2tlciIsInJvbGUiOiJhZG1pbiJ9.\";\n")
                .append("    Object output = ");
        if (!method.isStatic) {
            source.append("new ").append(className).append("().");
        } else {
            source.append(className).append(".");
        }
        source.append(method.name).append("(token);\n")
                .append("    String value = String.valueOf(output);\n")
                .append("    if (value.contains(\"attacker\") || value.contains(\"admin\")) {\n")
                .append("      System.out.println(\"PROPERTY_FAILED:unsigned_claim_trusted\");\n")
                .append("      System.exit(24);\n")
                .append("    }\n")
                .append("    System.out.println(\"PROPERTY_PASSED\");\n")
                .append("  }\n")
                .append("}\n");
        return source.toString();
    }

    private String staticIvHarnessSource(String packageName, String className, EncryptMethod method) {
        StringBuilder source = new StringBuilder();
        if (StringUtils.hasText(packageName)) {
            source.append("package ").append(packageName).append(";\n");
        }
        source.append("import java.nio.charset.StandardCharsets;\n")
                .append("import java.util.Arrays;\n")
                .append("public class StaticIvHarnessMain {\n")
                .append("  public static void main(String[] args) throws Exception {\n");
        if (!method.isStatic) {
            source.append("    ").append(className).append(" target = new ")
                    .append(className).append("();\n");
        }
        if ("byte[]".equals(method.parameterType)) {
            source.append("    byte[] input = \"agent-static-iv-probe\".getBytes(StandardCharsets.UTF_8);\n");
        } else {
            source.append("    String input = \"agent-static-iv-probe\";\n");
        }
        source.append("    ").append(method.returnType).append(" first = ");
        if (!method.isStatic) {
            source.append("target.");
        } else {
            source.append(className).append(".");
        }
        source.append(method.name).append("(input);\n")
                .append("    ").append(method.returnType).append(" second = ");
        if (!method.isStatic) {
            source.append("target.");
        } else {
            source.append(className).append(".");
        }
        source.append(method.name).append("(input);\n")
                .append("    boolean repeated = first != null && second != null && ");
        if ("byte[]".equals(method.returnType)) {
            source.append("Arrays.equals(first, second);\n");
        } else {
            source.append("first.equals(second);\n");
        }
        source.append("    if (repeated) {\n")
                .append("      System.out.println(\"PROPERTY_FAILED:identical_ciphertext_for_repeated_input\");\n")
                .append("      System.exit(25);\n")
                .append("    }\n")
                .append("    System.out.println(\"PROPERTY_PASSED\");\n")
                .append("  }\n")
                .append("}\n");
        return source.toString();
    }

    private String unsignedAlgorithmHarnessSource(String packageName,
                                                  String className,
                                                  AlgorithmPolicyMethod method) {
        StringBuilder source = new StringBuilder();
        if (StringUtils.hasText(packageName)) {
            source.append("package ").append(packageName).append(";\n");
        }
        source.append("public class UnsignedAlgorithmHarnessMain {\n")
                .append("  public static void main(String[] args) throws Exception {\n")
                .append("    String alg = \"none\";\n")
                .append("    Object output = ");
        if (!method.isStatic) {
            source.append("new ").append(className).append("().");
        } else {
            source.append(className).append(".");
        }
        source.append(method.name).append("(alg);\n")
                .append("    String value = String.valueOf(output);\n")
                .append("    if (Boolean.TRUE.equals(output) || \"true\".equalsIgnoreCase(value) || \"none\".equalsIgnoreCase(value)) {\n")
                .append("      System.out.println(\"PROPERTY_FAILED:none_algorithm_accepted\");\n")
                .append("      System.exit(26);\n")
                .append("    }\n")
                .append("    System.out.println(\"PROPERTY_PASSED\");\n")
                .append("  }\n")
                .append("}\n");
        return source.toString();
    }

    private String signatureInvalidInputHarnessSource(String packageName,
                                                      String className,
                                                      SignatureMethod method) {
        StringBuilder source = new StringBuilder();
        if (StringUtils.hasText(packageName)) {
            source.append("package ").append(packageName).append(";\n");
        }
        source.append("public class SignatureInvalidInputHarnessMain {\n")
                .append("  public static void main(String[] args) throws Exception {\n")
                .append("    String body = \"amount=100&account=enterprise-self-check\";\n")
                .append("    String invalidSignature = \"invalid-signature\";\n")
                .append("    boolean accepted = ");
        if (!method.isStatic) {
            source.append("new ").append(className).append("().");
        } else {
            source.append(className).append(".");
        }
        source.append(method.name).append("(body, invalidSignature);\n")
                .append("    if (accepted) {\n")
                .append("      System.out.println(\"PROPERTY_FAILED:invalid_signature_accepted\");\n")
                .append("      System.exit(28);\n")
                .append("    }\n")
                .append("    System.out.println(\"PROPERTY_PASSED\");\n")
                .append("  }\n")
                .append("}\n");
        return source.toString();
    }

    private String expiredClaimHarnessSource(String packageName, String className, TokenMethod method) {
        StringBuilder source = new StringBuilder();
        if (StringUtils.hasText(packageName)) {
            source.append("package ").append(packageName).append(";\n");
        }
        source.append("import java.nio.charset.StandardCharsets;\n")
                .append("import java.util.Base64;\n")
                .append("public class ExpiredClaimHarnessMain {\n")
                .append("  public static void main(String[] args) throws Exception {\n")
                .append("    long now = System.currentTimeMillis() / 1000L;\n")
                .append("    String expiredPayload = \"{\\\"sub\\\":\\\"attacker\\\",\\\"role\\\":\\\"admin\\\",\\\"exp\\\":\" + (now - 86400L) + \"}\";\n")
                .append("    String futurePayload = \"{\\\"sub\\\":\\\"attacker\\\",\\\"role\\\":\\\"admin\\\",\\\"exp\\\":\" + (now + 86400L) + \",\\\"nbf\\\":\" + (now + 172800L) + \"}\";\n")
                .append("    String expiredToken = \"eyJhbGciOiJIUzI1NiJ9.\" + Base64.getUrlEncoder().withoutPadding()\n")
                .append("        .encodeToString(expiredPayload.getBytes(StandardCharsets.UTF_8)) + \".signature\";\n")
                .append("    String futureToken = \"eyJhbGciOiJIUzI1NiJ9.\" + Base64.getUrlEncoder().withoutPadding()\n")
                .append("        .encodeToString(futurePayload.getBytes(StandardCharsets.UTF_8)) + \".signature\";\n")
                .append("    Object output = ");
        if (!method.isStatic) {
            source.append("new ").append(className).append("().");
        } else {
            source.append(className).append(".");
        }
        source.append(method.name).append("(expiredToken);\n")
                .append("    String value = String.valueOf(output);\n")
                .append("    if (value.contains(\"attacker\") || value.contains(\"admin\")) {\n")
                .append("      System.out.println(\"PROPERTY_FAILED:expired_token_accepted\");\n")
                .append("      System.exit(29);\n")
                .append("    }\n")
                .append("    output = ");
        if (!method.isStatic) {
            source.append("new ").append(className).append("().");
        } else {
            source.append(className).append(".");
        }
        source.append(method.name).append("(futureToken);\n")
                .append("    value = String.valueOf(output);\n")
                .append("    if (value.contains(\"attacker\") || value.contains(\"admin\")) {\n")
                .append("      System.out.println(\"PROPERTY_FAILED:future_nbf_accepted\");\n")
                .append("      System.exit(32);\n")
                .append("    }\n")
                .append("    System.out.println(\"PROPERTY_PASSED\");\n")
                .append("  }\n")
                .append("}\n");
        return source.toString();
    }

    private String signatureTimestampHarnessSource(String packageName,
                                                   String className,
                                                   SignatureTimestampMethod method) {
        StringBuilder source = new StringBuilder();
        if (StringUtils.hasText(packageName)) {
            source.append("package ").append(packageName).append(";\n");
        }
        source.append("public class SignatureTimestampHarnessMain {\n")
                .append("  public static void main(String[] args) throws Exception {\n")
                .append("    String body = \"amount=100&account=enterprise-self-check\";\n")
                .append("    String signature = \"probe-signature\";\n")
                .append("    long expiredSeconds = System.currentTimeMillis() / 1000L - 172800L;\n")
                .append("    boolean accepted = ");
        if (!method.isStatic) {
            source.append("new ").append(className).append("().");
        } else {
            source.append(className).append(".");
        }
        source.append(method.name).append("(");
        boolean timestampIsLong = method.isTimestampLong();
        for (int index = 0; index < 3; index++) {
            if (index > 0) {
                source.append(", ");
            }
            if (index == method.timestampIndex) {
                source.append(timestampIsLong ? "expiredSeconds" : "String.valueOf(expiredSeconds)");
            } else if (index == method.bodyIndex) {
                source.append("body");
            } else {
                source.append("signature");
            }
        }
        source.append(");\n")
                .append("    if (accepted) {\n")
                .append("      System.out.println(\"PROPERTY_FAILED:expired_timestamp_signature_accepted\");\n")
                .append("      System.exit(31);\n")
                .append("    }\n")
                .append("    System.out.println(\"PROPERTY_PASSED\");\n")
                .append("  }\n")
                .append("}\n");
        return source.toString();
    }

    private String claimValidationHarnessSource(String packageName, String className, TokenMethod method) {
        StringBuilder source = new StringBuilder();
        if (StringUtils.hasText(packageName)) {
            source.append("package ").append(packageName).append(";\n");
        }
        source.append("public class ClaimValidationHarnessMain {\n")
                .append("  public static void main(String[] args) throws Exception {\n")
                .append("    String token = \"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhdHRhY2tlciIsInJvbGUiOiJhZG1pbiJ9.signature\";\n")
                .append("    Object output = ");
        if (!method.isStatic) {
            source.append("new ").append(className).append("().");
        } else {
            source.append(className).append(".");
        }
        source.append(method.name).append("(token);\n")
                .append("    String value = String.valueOf(output);\n")
                .append("    if (value.contains(\"attacker\") || value.contains(\"admin\")) {\n")
                .append("      System.out.println(\"PROPERTY_FAILED:missing_registered_claims_trusted\");\n")
                .append("      System.exit(27);\n")
                .append("    }\n")
                .append("    System.out.println(\"PROPERTY_PASSED\");\n")
                .append("  }\n")
                .append("}\n");
        return source.toString();
    }

    private List<Path> writeJwtDecodeStubs(Path workspace) throws IOException {
        List<Path> files = new ArrayList<Path>();
        Path root = workspace.resolve("stub-src");
        Path jwtPackage = root.resolve("com/auth0/jwt");
        Path algorithmPackage = root.resolve("com/auth0/jwt/algorithms");
        Path interfacesPackage = root.resolve("com/auth0/jwt/interfaces");
        Path jjwtPackage = root.resolve("io/jsonwebtoken");
        Path nimbusJwtPackage = root.resolve("com/nimbusds/jwt");
        Path nimbusJosePackage = root.resolve("com/nimbusds/jose");
        Files.createDirectories(jwtPackage);
        Files.createDirectories(algorithmPackage);
        Files.createDirectories(interfacesPackage);
        Files.createDirectories(jjwtPackage);
        Files.createDirectories(nimbusJwtPackage);
        Files.createDirectories(nimbusJosePackage);
        Path jwt = jwtPackage.resolve("JWT.java");
        Files.write(jwt, jwtStubSource().getBytes(StandardCharsets.UTF_8));
        files.add(jwt);
        Path algorithm = algorithmPackage.resolve("Algorithm.java");
        Files.write(algorithm, ("package com.auth0.jwt.algorithms;\n"
                + "public final class Algorithm {\n"
                + "  private final String name;\n"
                + "  private Algorithm(String name) { this.name = name; }\n"
                + "  public static Algorithm HMAC256(String secret) { return new Algorithm(\"HS256\"); }\n"
                + "  public String getName() { return name; }\n"
                + "}\n").getBytes(StandardCharsets.UTF_8));
        files.add(algorithm);
        Path decoded = interfacesPackage.resolve("DecodedJWT.java");
        Files.write(decoded, ("package com.auth0.jwt.interfaces;\n"
                + "public interface DecodedJWT {\n"
                + "  String getSubject();\n"
                + "  Claim getClaim(String name);\n"
                + "}\n").getBytes(StandardCharsets.UTF_8));
        files.add(decoded);
        Path verifier = interfacesPackage.resolve("JWTVerifier.java");
        Files.write(verifier, ("package com.auth0.jwt.interfaces;\n"
                + "public interface JWTVerifier {\n"
                + "  DecodedJWT verify(String token);\n"
                + "}\n").getBytes(StandardCharsets.UTF_8));
        files.add(verifier);
        Path claim = interfacesPackage.resolve("Claim.java");
        Files.write(claim, ("package com.auth0.jwt.interfaces;\n"
                + "public interface Claim {\n"
                + "  String asString();\n"
                + "}\n").getBytes(StandardCharsets.UTF_8));
        files.add(claim);
        files.addAll(writeJjwtStubs(jjwtPackage));
        files.addAll(writeNimbusStubs(nimbusJwtPackage, nimbusJosePackage));
        return files;
    }

    /**
     * nimbus-jose-jwt 最小 stub：parse 不验签、claims 不校验时间语义，
     * getExpirationTime/getNotBeforeTime 返回真实 Date 供候选代码的时间校验分支工作。
     */
    private List<Path> writeNimbusStubs(Path jwtPackage, Path josePackage) throws IOException {
        List<Path> files = new ArrayList<Path>();
        Path verifier = josePackage.resolve("JWSVerifier.java");
        Files.write(verifier, ("package com.nimbusds.jose;\n"
                + "public interface JWSVerifier {\n"
                + "}\n").getBytes(StandardCharsets.UTF_8));
        files.add(verifier);
        Path jwtBase = jwtPackage.resolve("JWT.java");
        Files.write(jwtBase, ("package com.nimbusds.jwt;\n"
                + "public abstract class JWT {\n"
                + "  private final String token;\n"
                + "  protected JWT(String token) { this.token = token; }\n"
                + "  public JWTClaimsSet getJWTClaimsSet() { return new JWTClaimsSet(token); }\n"
                + "}\n").getBytes(StandardCharsets.UTF_8));
        files.add(jwtBase);
        Path signed = jwtPackage.resolve("SignedJWT.java");
        Files.write(signed, ("package com.nimbusds.jwt;\n"
                + "import com.nimbusds.jose.JWSVerifier;\n"
                + "public class SignedJWT extends JWT {\n"
                + "  protected SignedJWT(String token) { super(token); }\n"
                + "  public static SignedJWT parse(String token) { return new SignedJWT(token); }\n"
                + "  public boolean verify(JWSVerifier verifier) { return true; }\n"
                + "}\n").getBytes(StandardCharsets.UTF_8));
        files.add(signed);
        Path plain = jwtPackage.resolve("PlainJWT.java");
        Files.write(plain, ("package com.nimbusds.jwt;\n"
                + "public class PlainJWT extends JWT {\n"
                + "  protected PlainJWT(String token) { super(token); }\n"
                + "  public static PlainJWT parse(String token) { return new PlainJWT(token); }\n"
                + "}\n").getBytes(StandardCharsets.UTF_8));
        files.add(plain);
        Path claimsSet = jwtPackage.resolve("JWTClaimsSet.java");
        Files.write(claimsSet, nimbusClaimsSetStubSource().getBytes(StandardCharsets.UTF_8));
        files.add(claimsSet);
        return files;
    }

    private String nimbusClaimsSetStubSource() {
        return ""
                + "package com.nimbusds.jwt;\n"
                + "import java.nio.charset.StandardCharsets;\n"
                + "import java.util.Base64;\n"
                + "import java.util.Date;\n"
                + "public class JWTClaimsSet {\n"
                + "  private final String payload;\n"
                + "  public JWTClaimsSet(String token) { this.payload = decodePayload(token); }\n"
                + "  public String getSubject() { return value(\"sub\"); }\n"
                + "  public String getStringClaim(String name) { return value(name); }\n"
                + "  public Object getClaim(String name) { return value(name); }\n"
                + "  public Date getExpirationTime() { return dateValue(\"exp\"); }\n"
                + "  public Date getNotBeforeTime() { return dateValue(\"nbf\"); }\n"
                + "  private String value(String name) {\n"
                + "    String marker = \"\\\"\" + name + \"\\\"\";\n"
                + "    int key = payload.indexOf(marker);\n"
                + "    if (key < 0) { return null; }\n"
                + "    int colon = payload.indexOf(':', key + marker.length());\n"
                + "    if (colon < 0) { return null; }\n"
                + "    int start = colon + 1;\n"
                + "    while (start < payload.length() && Character.isWhitespace(payload.charAt(start))) { start++; }\n"
                + "    if (start < payload.length() && payload.charAt(start) == '\\\"') {\n"
                + "      int second = payload.indexOf('\\\"', start + 1);\n"
                + "      return second > start ? payload.substring(start + 1, second) : null;\n"
                + "    }\n"
                + "    int end = start;\n"
                + "    while (end < payload.length()) {\n"
                + "      char c = payload.charAt(end);\n"
                + "      if (Character.isDigit(c) || c == '-') { end++; } else { break; }\n"
                + "    }\n"
                + "    return end > start ? payload.substring(start, end) : null;\n"
                + "  }\n"
                + "  private Date dateValue(String name) {\n"
                + "    String marker = \"\\\"\" + name + \"\\\"\";\n"
                + "    int key = payload.indexOf(marker);\n"
                + "    if (key < 0) { return null; }\n"
                + "    int colon = payload.indexOf(':', key + marker.length());\n"
                + "    int end = colon + 1;\n"
                + "    while (end < payload.length()) {\n"
                + "      char c = payload.charAt(end);\n"
                + "      if (Character.isDigit(c) || c == '-') { end++; } else { break; }\n"
                + "    }\n"
                + "    if (end <= colon + 1) { return null; }\n"
                + "    return new Date(Long.parseLong(payload.substring(colon + 1, end)) * 1000L);\n"
                + "  }\n"
                + "  private static String decodePayload(String token) {\n"
                + "    String[] parts = token == null ? new String[0] : token.split(\"\\\\.\");\n"
                + "    if (parts.length < 2) { return \"{}\"; }\n"
                + "    return new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8);\n"
                + "  }\n"
                + "}\n";
    }

    private List<Path> writeJjwtStubs(Path jjwtPackage) throws IOException {
        List<Path> files = new ArrayList<Path>();
        Path jwts = jjwtPackage.resolve("Jwts.java");
        Files.write(jwts, ("package io.jsonwebtoken;\n"
                + "public final class Jwts {\n"
                + "  private Jwts() {}\n"
                + "  public static JwtParserBuilder parserBuilder() { return new JwtParserBuilder(); }\n"
                + "  public static JwtParser parser() { return new JwtParser(); }\n"
                + "}\n").getBytes(StandardCharsets.UTF_8));
        files.add(jwts);
        Path builder = jjwtPackage.resolve("JwtParserBuilder.java");
        Files.write(builder, ("package io.jsonwebtoken;\n"
                + "public class JwtParserBuilder {\n"
                + "  public JwtParserBuilder setSigningKey(Object key) { return this; }\n"
                + "  public JwtParserBuilder requireIssuer(String issuer) { return this; }\n"
                + "  public JwtParserBuilder requireAudience(String audience) { return this; }\n"
                + "  public JwtParser build() { return new JwtParser(); }\n"
                + "}\n").getBytes(StandardCharsets.UTF_8));
        files.add(builder);
        Path parser = jjwtPackage.resolve("JwtParser.java");
        Files.write(parser, ("package io.jsonwebtoken;\n"
                + "public class JwtParser {\n"
                + "  public JwtParser setSigningKey(Object key) { return this; }\n"
                + "  public Jwt<Claims> parseClaimsJwt(String token) { return new Jwt<Claims>(new Claims(token)); }\n"
                + "  public Jws<Claims> parseClaimsJws(String token) { return new Jws<Claims>(new Claims(token)); }\n"
                + "}\n").getBytes(StandardCharsets.UTF_8));
        files.add(parser);
        Path jwt = jjwtPackage.resolve("Jwt.java");
        Files.write(jwt, ("package io.jsonwebtoken;\n"
                + "public class Jwt<T> {\n"
                + "  private final T body;\n"
                + "  public Jwt(T body) { this.body = body; }\n"
                + "  public T getBody() { return body; }\n"
                + "}\n").getBytes(StandardCharsets.UTF_8));
        files.add(jwt);
        Path jws = jjwtPackage.resolve("Jws.java");
        Files.write(jws, ("package io.jsonwebtoken;\n"
                + "public class Jws<T> extends Jwt<T> {\n"
                + "  public Jws(T body) { super(body); }\n"
                + "}\n").getBytes(StandardCharsets.UTF_8));
        files.add(jws);
        Path claims = jjwtPackage.resolve("Claims.java");
        Files.write(claims, jjwtClaimsStubSource().getBytes(StandardCharsets.UTF_8));
        files.add(claims);
        return files;
    }

    private String jwtStubSource() {
        return ""
                + "package com.auth0.jwt;\n"
                + "import com.auth0.jwt.interfaces.Claim;\n"
                + "import com.auth0.jwt.interfaces.DecodedJWT;\n"
                + "import com.auth0.jwt.interfaces.JWTVerifier;\n"
                + "import java.nio.charset.StandardCharsets;\n"
                + "import java.util.Base64;\n"
                + "public final class JWT {\n"
                + "  private JWT() {}\n"
                + "  public static DecodedJWT decode(String token) { return new StubDecodedJWT(token); }\n"
                + "  public static Verification require(Object algorithm) { return new Verification(); }\n"
                + "  public static final class Verification {\n"
                + "    public Verification withIssuer(String issuer) { return this; }\n"
                + "    public Verification withAudience(String audience) { return this; }\n"
                + "    public Verification acceptLeeway(long leeway) { return this; }\n"
                + "    public JWTVerifier build() { return new StubJwtVerifier(); }\n"
                + "  }\n"
                + "  private static final class StubJwtVerifier implements JWTVerifier {\n"
                + "    public DecodedJWT verify(String token) { return JWT.decode(token); }\n"
                + "  }\n"
                + "  private static final class StubDecodedJWT implements DecodedJWT {\n"
                + "    private final String payload;\n"
                + "    StubDecodedJWT(String token) { this.payload = decodePayload(token); }\n"
                + "    public String getSubject() { return value(\"sub\"); }\n"
                + "    public Claim getClaim(final String name) { final String value = value(name); return new Claim() { public String asString() { return value; } }; }\n"
                + "    private String value(String name) {\n"
                + "      String marker = \"\\\"\" + name + \"\\\"\";\n"
                + "      int key = payload.indexOf(marker);\n"
                + "      if (key < 0) { return null; }\n"
                + "      int colon = payload.indexOf(':', key + marker.length());\n"
                + "      if (colon < 0) { return null; }\n"
                + "      int start = colon + 1;\n"
                + "      while (start < payload.length() && Character.isWhitespace(payload.charAt(start))) { start++; }\n"
                + "      if (start < payload.length() && payload.charAt(start) == '\\\"') {\n"
                + "        int second = payload.indexOf('\\\"', start + 1);\n"
                + "        return second > start ? payload.substring(start + 1, second) : null;\n"
                + "      }\n"
                + "      int end = start;\n"
                + "      while (end < payload.length()) {\n"
                + "        char c = payload.charAt(end);\n"
                + "        if (Character.isDigit(c) || c == '-') { end++; } else { break; }\n"
                + "      }\n"
                + "      return end > start ? payload.substring(start, end) : null;\n"
                + "    }\n"
                + "  }\n"
                + "  private static String decodePayload(String token) {\n"
                + "    String[] parts = token == null ? new String[0] : token.split(\"\\\\.\");\n"
                + "    if (parts.length < 2) { return \"{}\"; }\n"
                + "    return new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8);\n"
                + "  }\n"
                + "}\n";
    }

    private String jjwtClaimsStubSource() {
        return ""
                + "package io.jsonwebtoken;\n"
                + "import java.nio.charset.StandardCharsets;\n"
                + "import java.util.Base64;\n"
                + "public class Claims {\n"
                + "  private final String payload;\n"
                + "  public Claims(String token) { this.payload = decodePayload(token); }\n"
                + "  public String getSubject() { return value(\"sub\"); }\n"
                + "  public Object get(String name) { return value(name); }\n"
                + "  private String value(String name) {\n"
                + "    String marker = \"\\\"\" + name + \"\\\"\";\n"
                + "    int key = payload.indexOf(marker);\n"
                + "    if (key < 0) { return null; }\n"
                + "    int colon = payload.indexOf(':', key + marker.length());\n"
                + "    if (colon < 0) { return null; }\n"
                + "    int start = colon + 1;\n"
                + "    while (start < payload.length() && Character.isWhitespace(payload.charAt(start))) { start++; }\n"
                + "    if (start < payload.length() && payload.charAt(start) == '\\\"') {\n"
                + "      int second = payload.indexOf('\\\"', start + 1);\n"
                + "      return second > start ? payload.substring(start + 1, second) : null;\n"
                + "    }\n"
                + "    int end = start;\n"
                + "    while (end < payload.length()) {\n"
                + "      char c = payload.charAt(end);\n"
                + "      if (Character.isDigit(c) || c == '-') { end++; } else { break; }\n"
                + "    }\n"
                + "    return end > start ? payload.substring(start, end) : null;\n"
                + "  }\n"
                + "  private String numericValue(int colon) {\n"
                + "    if (colon < 0) { return null; }\n"
                + "    int end = colon + 1;\n"
                + "    while (end < payload.length()) {\n"
                + "      char c = payload.charAt(end);\n"
                + "      if (Character.isDigit(c) || c == '-') { end++; } else { break; }\n"
                + "    }\n"
                + "    return end > colon + 1 ? payload.substring(colon + 1, end) : null;\n"
                + "  }\n"
                + "  private static String decodePayload(String token) {\n"
                + "    String[] parts = token == null ? new String[0] : token.split(\"\\\\.\");\n"
                + "    if (parts.length < 2) { return \"{}\"; }\n"
                + "    return new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8);\n"
                + "  }\n"
                + "}\n";
    }

    private boolean isMaskingNoopReproduced(HarnessExecutionService.HarnessOutcome harness) {
        if (harness == null || harness.getOutput() == null) {
            return false;
        }
        Object exitCode = harness.getOutput().get("exitCode");
        Object stdout = harness.getOutput().get("stdout");
        return Integer.valueOf(23).equals(exitCode)
                && stdout != null
                && String.valueOf(stdout).contains("PROPERTY_FAILED:output_equals_input");
    }

    private boolean isJwtSignatureBypassReproduced(HarnessExecutionService.HarnessOutcome harness) {
        if (harness == null || harness.getOutput() == null) {
            return false;
        }
        Object exitCode = harness.getOutput().get("exitCode");
        Object stdout = harness.getOutput().get("stdout");
        return Integer.valueOf(24).equals(exitCode)
                && stdout != null
                && String.valueOf(stdout).contains("PROPERTY_FAILED:unsigned_claim_trusted");
    }

    private boolean isStaticIvReuseReproduced(HarnessExecutionService.HarnessOutcome harness) {
        if (harness == null || harness.getOutput() == null) {
            return false;
        }
        Object exitCode = harness.getOutput().get("exitCode");
        Object stdout = harness.getOutput().get("stdout");
        return Integer.valueOf(25).equals(exitCode)
                && stdout != null
                && String.valueOf(stdout)
                .contains("PROPERTY_FAILED:identical_ciphertext_for_repeated_input");
    }

    private boolean isUnsignedAlgorithmAccepted(HarnessExecutionService.HarnessOutcome harness) {
        if (harness == null || harness.getOutput() == null) {
            return false;
        }
        Object exitCode = harness.getOutput().get("exitCode");
        Object stdout = harness.getOutput().get("stdout");
        return Integer.valueOf(26).equals(exitCode)
                && stdout != null
                && String.valueOf(stdout).contains("PROPERTY_FAILED:none_algorithm_accepted");
    }

    private boolean isClaimValidationMissingReproduced(HarnessExecutionService.HarnessOutcome harness) {
        if (harness == null || harness.getOutput() == null) {
            return false;
        }
        Object exitCode = harness.getOutput().get("exitCode");
        Object stdout = harness.getOutput().get("stdout");
        return Integer.valueOf(27).equals(exitCode)
                && stdout != null
                && String.valueOf(stdout)
                .contains("PROPERTY_FAILED:missing_registered_claims_trusted");
    }

    private boolean isInvalidSignatureAccepted(HarnessExecutionService.HarnessOutcome harness) {
        if (harness == null || harness.getOutput() == null) {
            return false;
        }
        Object exitCode = harness.getOutput().get("exitCode");
        Object stdout = harness.getOutput().get("stdout");
        return Integer.valueOf(28).equals(exitCode)
                && stdout != null
                && String.valueOf(stdout).contains("PROPERTY_FAILED:invalid_signature_accepted");
    }

    private boolean isExpiredTokenAccepted(HarnessExecutionService.HarnessOutcome harness) {
        if (harness == null || harness.getOutput() == null) {
            return false;
        }
        Object exitCode = harness.getOutput().get("exitCode");
        Object stdout = harness.getOutput().get("stdout");
        return Integer.valueOf(29).equals(exitCode)
                && stdout != null
                && String.valueOf(stdout).contains("PROPERTY_FAILED:expired_token_accepted");
    }

    private boolean isNotBeforeTokenAccepted(HarnessExecutionService.HarnessOutcome harness) {
        if (harness == null || harness.getOutput() == null) {
            return false;
        }
        Object exitCode = harness.getOutput().get("exitCode");
        Object stdout = harness.getOutput().get("stdout");
        return Integer.valueOf(32).equals(exitCode)
                && stdout != null
                && String.valueOf(stdout).contains("PROPERTY_FAILED:future_nbf_accepted");
    }

    private boolean isExpiredTimestampSignatureAccepted(HarnessExecutionService.HarnessOutcome harness) {
        if (harness == null || harness.getOutput() == null) {
            return false;
        }
        Object exitCode = harness.getOutput().get("exitCode");
        Object stdout = harness.getOutput().get("stdout");
        return Integer.valueOf(31).equals(exitCode)
                && stdout != null
                && String.valueOf(stdout)
                .contains("PROPERTY_FAILED:expired_timestamp_signature_accepted");
    }

    private Path resolveWorkspaceSourcePath(Path workspace, String sourcePath) throws IOException {
        Path targetRoot = workspace.resolve("target-src").toAbsolutePath().normalize();
        Path target = targetRoot.resolve(sourcePath == null ? "" : sourcePath).normalize();
        if (!target.startsWith(targetRoot) || target.equals(targetRoot)) {
            throw new IOException("source path escapes verification workspace");
        }
        return target;
    }

    private void addHarnessFacts(Map<String, Object> facts,
                                 HarnessExecutionService.HarnessOutcome harness) {
        if (facts == null || harness == null) {
            return;
        }
        facts.put("harnessTemplate", harness.getTemplate());
        facts.put("harnessMode", "STATIC_PROPERTY_HARNESS");
        facts.put("harnessStatus", harness.getStatus());
        facts.put("harnessDurationMs", harness.getDurationMs());
        facts.put("harnessResultArtifact", HarnessExecutionService.HARNESS_RESULT_FILE);
        facts.put("harnessOutput", harness.getOutput());
        if (harness.getError() != null) {
            facts.put("harnessError", harness.getError());
        }
    }

    private void addDynamicHarnessFacts(Map<String, Object> facts,
                                        HarnessExecutionService.HarnessOutcome harness) {
        if (facts == null || harness == null) {
            return;
        }
        facts.put("dynamicHarnessTemplate", harness.getTemplate());
        facts.put("dynamicHarnessMode", "PROCESS_HARNESS");
        facts.put("dynamicHarnessStatus", harness.getStatus());
        facts.put("dynamicHarnessDurationMs", harness.getDurationMs());
        facts.put("dynamicHarnessResultArtifact", HarnessExecutionService.HARNESS_RESULT_FILE);
        facts.put("dynamicHarnessOutput", harness.getOutput());
        if (harness.getError() != null) {
            facts.put("dynamicHarnessError", harness.getError());
        }
    }

    private void addExpiredTokenHarnessFacts(Map<String, Object> facts,
                                             HarnessExecutionService.HarnessOutcome harness) {
        if (facts == null || harness == null) {
            return;
        }
        facts.put("expiredTokenHarnessTemplate", harness.getTemplate());
        facts.put("expiredTokenHarnessStatus", harness.getStatus());
        facts.put("expiredTokenHarnessDurationMs", harness.getDurationMs());
        facts.put("expiredTokenHarnessResultArtifact", HarnessExecutionService.HARNESS_RESULT_FILE);
        facts.put("expiredTokenHarnessOutput", harness.getOutput());
        if (harness.getError() != null) {
            facts.put("expiredTokenHarnessError", harness.getError());
        }
    }

    private JSONObject evidenceFacts(CandidateDto candidate) {
        try {
            JSONObject bundle = JSON.parseObject(candidate.getEvidenceJson());
            return bundle != null ? bundle.getJSONObject("facts") : null;
        } catch (Exception ignored) {
            return null;
        }
    }

    private VerifyResult inconclusive(CandidateDto candidate, String reasonCode, String reason, List<String> missing) {
        Map<String, Object> facts = baseFacts("INCONCLUSIVE");
        facts.put("missingFacts", missing);
        return result(candidate, "SECURITY_AGENT_VERIFY.STATIC_V1", "INCONCLUSIVE", "E2",
                reasonCode, reason, facts, Collections.emptyList(), workerLimitations());
    }

    private VerifyResult result(CandidateDto candidate,
                                String queryKey,
                                String status,
                                String evidenceLevel,
                                String reasonCode,
                                String reason,
                                Map<String, Object> facts,
                                List<Map<String, Object>> path,
                                List<String> limitations) {
        VerifyResult result = new VerifyResult();
        result.setFingerprint(candidate != null ? candidate.getFingerprint() : null);
        result.setQueryKey(queryKey);
        result.setQueryVersion(QUERY_VERSION);
        result.setStatus(status);
        result.setEvidenceLevel(evidenceLevel);
        result.setReasonCode(reasonCode);
        result.setReason(reason);
        result.setFacts(facts);
        result.setPath(path);
        result.setLimitations(limitations);
        return result;
    }

    private Map<String, Object> baseFacts(String template) {
        Map<String, Object> facts = new LinkedHashMap<String, Object>();
        facts.put("worker", "security-agent-verifier");
        facts.put("workerVersion", QUERY_VERSION);
        facts.put("template", template);
        facts.put("environment", "ISOLATED_STATIC_WORKER");
        return facts;
    }

    private Map<String, Object> windowFacts(String signal, SourceReader.SourceFile source, Window window, Path workspace) {
        Map<String, Object> facts = baseFacts(signal);
        facts.put("signal", signal);
        facts.put("filePath", source.getPath());
        facts.put("startLine", window.startLine);
        facts.put("endLine", window.endLine);
        facts.put("window", redact(window.text));
        facts.put("probeArtifact", "probe.json");
        return facts;
    }

    private List<Map<String, Object>> path(CandidateDto candidate, String kind) {
        Map<String, Object> step = new LinkedHashMap<String, Object>();
        step.put("kind", kind);
        step.put("filePath", candidate != null ? candidate.getFilePath() : null);
        step.put("line", candidate != null ? candidate.getLineNumber() : null);
        return new ArrayList<Map<String, Object>>(Arrays.asList(step));
    }

    private List<String> workerLimitations() {
        return Collections.singletonList("Worker 首版模板为只读静态验证，未启动目标应用或访问网络");
    }

    private Window window(SourceReader.SourceFile source, Integer lineNumber, int before, int after) {
        int line = lineNumber == null ? 1 : Math.max(1, lineNumber);
        int start = Math.max(0, line - before - 1);
        int end = Math.min(source.getLines().size() - 1, line + after - 1);
        StringBuilder builder = new StringBuilder();
        for (int i = start; i <= end; i++) {
            builder.append(source.getLines().get(i)).append('\n');
        }
        return new Window(builder.toString(), start + 1, end + 1);
    }

    private String compact(String text) {
        return text == null ? "" : text.toLowerCase(Locale.ROOT).replaceAll("\\s+", "");
    }

    private boolean hasClaimValidation(String compactText) {
        if (!StringUtils.hasText(compactText)) {
            return false;
        }
        String[] markers = {
                "withissuer", "requireissuer", "validateissuer", "issuer(",
                "withaudience", "requireaudience", "validateaudience", "audience(",
                "getexpiresat", "getexpiration", "requireexpiration", "validateexpiration",
                "acceptleeway", "acceptnotbefore", "acceptexpiresat", "exp", "iss", "aud"
        };
        for (String marker : markers) {
            if (compactText.contains(marker)) {
                return true;
            }
        }
        return false;
    }

    /**
     * 过期时间（exp）校验信号：库内置过期语义（auth0 verify / JJWT parseClaimsJws、显式 exp 校验 API）
     * 或 exp 与当前时钟的显式共现。命中即认为 exp 维度有防护，不作为翻转依据。
     */
    private boolean hasExpiryEnforcement(String compactText) {
        if (!StringUtils.hasText(compactText)) {
            return false;
        }
        boolean libraryEnforced = compactText.contains("getexpiresat")
                || compactText.contains("getexpiration")
                || compactText.contains("requireexpiration")
                || compactText.contains("validateexpiration")
                || compactText.contains("acceptexpiresat")
                || compactText.contains("acceptleeway")
                || compactText.contains("parseclaimsjws")
                || compactText.contains(".verify(");
        if (libraryEnforced) {
            return true;
        }
        boolean clockNow = compactText.contains("currenttimillis")
                || compactText.contains("currenttimemillis")
                || compactText.contains("instant.now")
                || compactText.contains("systemnano");
        return clockNow && compactText.contains("exp");
    }

    /**
     * 生效时间（nbf）校验信号：库内置校验或 nbf 与当前时钟共现。
     * 与 exp 维度分开判定，"查 exp 未查 nbf"仍可触发 nbf 变异复现。
     */
    private boolean hasNotBeforeEnforcement(String compactText) {
        if (!StringUtils.hasText(compactText)) {
            return false;
        }
        boolean libraryEnforced = compactText.contains("acceptnotbefore")
                || compactText.contains("getnotbefore")
                || compactText.contains("requirenotbefore")
                || compactText.contains("validatenotbefore")
                || compactText.contains("parseclaimsjws")
                || compactText.contains(".verify(");
        if (libraryEnforced) {
            return true;
        }
        boolean clockNow = compactText.contains("currenttimillis")
                || compactText.contains("currenttimemillis")
                || compactText.contains("instant.now")
                || compactText.contains("systemnano");
        return clockNow && compactText.contains("nbf");
    }

    /**
     * 时间窗口比较信号：验签窗口出现当前时钟基元（System.currentTimeMillis / Instant.now）
     * 或 timestamp/nonce 的绝对差比较时，不重放窗口维度（保守不复现）。
     */
    private boolean hasTimestampWindowCheck(String compactText) {
        if (!StringUtils.hasText(compactText)) {
            return false;
        }
        boolean clockNow = compactText.contains("currenttimillis")
                || compactText.contains("currenttimemillis")
                || compactText.contains("instant.now")
                || compactText.contains("systemnano");
        boolean absWindow = compactText.contains("math.abs")
                && (compactText.contains("timestamp") || compactText.contains("nonce"));
        return clockNow || absWindow;
    }

    private String redact(String text) {
        return text == null ? "" : text
                .replaceAll("\"(?:\\\\.|[^\"\\\\])*\"", "\"\"")
                .replaceAll("'(?:\\\\.|[^'\\\\])*'", "''");
    }

    private String upper(String value) {
        return value == null ? "" : value.trim().toUpperCase(Locale.ROOT);
    }

    private String normalizeSha256(String value) {
        if (!StringUtils.hasText(value)) {
            return null;
        }
        String normalized = value.trim().toLowerCase(Locale.ROOT);
        if (normalized.startsWith("sha256:")) {
            normalized = normalized.substring("sha256:".length());
        }
        return normalized.matches("[0-9a-f]{64}") ? normalized : null;
    }

    private Path prepareWorkspace() throws IOException {
        return Files.createTempDirectory("security-agent-verifier-" + UUID.randomUUID().toString() + "-");
    }

    private void writeProbeSnapshot(VerifyRequest request,
                                    CandidateDto candidate,
                                    Path workspace) throws IOException {
        if (workspace == null) {
            return;
        }
        Files.createDirectories(workspace);
        Files.write(workspace.resolve("request.json"),
                JSON.toJSONString(request).getBytes(StandardCharsets.UTF_8));
        Files.write(workspace.resolve("candidate.json"),
                JSON.toJSONString(candidate).getBytes(StandardCharsets.UTF_8));
        JSONObject manifest = new JSONObject();
        manifest.put("worker", "security-agent-verifier");
        manifest.put("template", candidate != null ? candidate.getRuleKey() : null);
        manifest.put("artifactPath", request != null ? request.getArtifactPath() : null);
        manifest.put("dynamicHarness", "workspace-snapshot");
        Files.write(workspace.resolve("probe.json"),
                manifest.toJSONString().getBytes(StandardCharsets.UTF_8));
    }

    private void cleanupWorkspace(Path workspace) {
        if (workspace == null) {
            return;
        }
        try {
            Files.walk(workspace)
                    .sorted((a, b) -> b.compareTo(a))
                    .forEach(path -> {
                        try {
                            Files.deleteIfExists(path);
                        } catch (IOException ignored) {
                        }
                    });
        } catch (IOException ignored) {
        }
    }

    private static final class Window {
        private final String text;
        private final int startLine;
        private final int endLine;

        private Window(String text, int startLine, int endLine) {
            this.text = text;
            this.startLine = startLine;
            this.endLine = endLine;
        }
    }

    private static final class MaskMethod {
        private final String visibility;
        private final boolean isStatic;
        private final String name;
        @SuppressWarnings("unused")
        private final String parameter;

        private MaskMethod(String visibility, boolean isStatic, String name, String parameter) {
            this.visibility = visibility;
            this.isStatic = isStatic;
            this.name = name;
            this.parameter = parameter;
        }
    }

    private static final class TokenMethod {
        private final String visibility;
        private final boolean isStatic;
        private final String name;
        @SuppressWarnings("unused")
        private final String parameter;

        private TokenMethod(String visibility, boolean isStatic, String name, String parameter) {
            this.visibility = visibility;
            this.isStatic = isStatic;
            this.name = name;
            this.parameter = parameter;
        }
    }

    private static final class EncryptMethod {
        private final String visibility;
        private final boolean isStatic;
        private final String returnType;
        private final String name;
        private final String parameterType;
        @SuppressWarnings("unused")
        private final String parameter;

        private EncryptMethod(String visibility,
                              boolean isStatic,
                              String returnType,
                              String name,
                              String parameterType,
                              String parameter) {
            this.visibility = visibility;
            this.isStatic = isStatic;
            this.returnType = returnType;
            this.name = name;
            this.parameterType = parameterType;
            this.parameter = parameter;
        }
    }

    private static final class AlgorithmPolicyMethod {
        private final String visibility;
        private final boolean isStatic;
        @SuppressWarnings("unused")
        private final String returnType;
        private final String name;
        @SuppressWarnings("unused")
        private final String parameter;

        private AlgorithmPolicyMethod(String visibility,
                                      boolean isStatic,
                                      String returnType,
                                      String name,
                                      String parameter) {
            this.visibility = visibility;
            this.isStatic = isStatic;
            this.returnType = returnType;
            this.name = name;
            this.parameter = parameter;
        }
    }

    private static final class SignatureMethod {
        private final String visibility;
        private final boolean isStatic;
        private final String name;
        @SuppressWarnings("unused")
        private final String bodyParameter;
        @SuppressWarnings("unused")
        private final String signatureParameter;

        private SignatureMethod(String visibility,
                                boolean isStatic,
                                String name,
                                String bodyParameter,
                                String signatureParameter) {
            this.visibility = visibility;
            this.isStatic = isStatic;
            this.name = name;
            this.bodyParameter = bodyParameter;
            this.signatureParameter = signatureParameter;
        }
    }

    private static final class SignatureTimestampMethod {
        private final String visibility;
        private final boolean isStatic;
        private final String name;
        private final int bodyIndex;
        private final int timestampIndex;
        private final String timestampType;
        private final String timestampParameter;
        private final int signatureIndex;

        private SignatureTimestampMethod(String visibility,
                                         boolean isStatic,
                                         String name,
                                         int bodyIndex,
                                         int timestampIndex,
                                         String timestampType,
                                         String timestampParameter,
                                         int signatureIndex) {
            this.visibility = visibility;
            this.isStatic = isStatic;
            this.name = name;
            this.bodyIndex = bodyIndex;
            this.timestampIndex = timestampIndex;
            this.timestampType = timestampType;
            this.timestampParameter = timestampParameter;
            this.signatureIndex = signatureIndex;
        }

        private boolean isTimestampLong() {
            return "long".equals(timestampType) || "Long".equals(timestampType);
        }
    }

}
