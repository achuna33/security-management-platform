package com.codeaudit.code_audit_backend.agent;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

@Component
public class TokenSignatureStaticVerifier implements SecurityAgentStaticVerifier {

    static final String QUERY_KEY = "TOKEN_SIGNATURE_BYPASS.STATIC_V0";
    static final String QUERY_VERSION = SecurityAgentVerificationPlanner.QUERY_PACK_VERSION;
    private static final int MAX_SOURCE_ENTRIES = 8000;
    private static final long MAX_SOURCE_BYTES = 2L * 1024L * 1024L;
    private static final Set<String> SOURCE_EXTENSIONS = Collections.unmodifiableSet(
            new LinkedHashSet<String>(Arrays.asList(".java", ".kt", ".groovy", ".js", ".jsx", ".ts", ".tsx", ".py")));
    private static final String[] TOKEN_CONTEXT_MARKERS = {
            "jwt", "token", "claim", "signature", "signing", "issuer", "audience", "subject"
    };
    private static final String[] SECURE_VERIFICATION_MARKERS = {
            "verifysignature", "verify(", "parseclaimsjws", "parserbuilder", "require(", "setsigningkey"
    };
    private static final String[] TRUST_MARKERS = {
            "getclaims", "getsubject", "getauthorities", "setauthentication",
            "securitycontextholder", "principal", "authenticated"
    };
    private static final String[] CLAIM_VALIDATION_MARKERS = {
            "withissuer", "requireissuer", "validateissuer", "issuer(",
            "withaudience", "requireaudience", "validateaudience", "audience(",
            "getexpiresat", "getexpiration", "requireexpiration", "validateexpiration",
            "acceptleeway", "acceptnotbefore", "acceptexpiresat", "exp", "iss", "aud"
    };
    private static final String[] REJECTION_MARKERS = {
            "throw", "return false", "reject", "deny", "invalid token", "unsupported algorithm",
            "algorithm not allowed", "none is not allowed"
    };

    @Override
    public boolean supports(SecurityAgentCandidate candidate) {
        if (candidate == null || !SecurityAgentModules.CRYPTO_PRIVACY.equalsIgnoreCase(candidate.getModule())) {
            return false;
        }
        String ruleKey = candidate.getRuleKey();
        return "TOKEN_SIGNATURE_VERIFICATION_BYPASS".equals(ruleKey)
                || "TOKEN_UNSIGNED_ALGORITHM_ALLOWED".equals(ruleKey)
                || "TOKEN_CLAIM_VALIDATION_MISSING".equals(ruleKey);
    }

    @Override
    public SecurityAgentVerifyResult verify(SecurityAgentAnalysisContext context,
                                            SecurityAgentCandidate candidate) throws Exception {
        if (context == null || context.getArtifactPath() == null || !Files.exists(context.getArtifactPath())) {
            return inconclusive(candidate, "MISSING_ARTIFACT",
                    "缺少制品路径，无法验证 Token / 签名路径", Collections.singletonList("artifactPath"));
        }
        List<SecurityAgentSourceReader.SourceFile> sources = SecurityAgentSourceReader.read(
                context.getArtifactPath(), SOURCE_EXTENSIONS, MAX_SOURCE_ENTRIES, MAX_SOURCE_BYTES);
        SecurityAgentSourceReader.SourceFile source = findByPath(sources, candidate.getFilePath());
        if (source == null) {
            return inconclusive(candidate, "TOKEN_SOURCE_NOT_FOUND",
                    "未找到候选源码文件，无法确认 Token 路径", Collections.singletonList(candidate.getFilePath()));
        }
        int lineNumber = candidate.getLineNumber() == null ? 1 : candidate.getLineNumber().intValue();
        Window window = window(source, lineNumber, 12, 12);
        if ("TOKEN_UNSIGNED_ALGORITHM_ALLOWED".equals(candidate.getRuleKey())) {
            return verifyUnsignedAlgorithm(candidate, source, window, lineNumber);
        }
        if ("TOKEN_CLAIM_VALIDATION_MISSING".equals(candidate.getRuleKey())) {
            return verifyClaimValidation(candidate, source, window, lineNumber);
        }
        return verifySignatureBypass(candidate, source, window, lineNumber);
    }

    private SecurityAgentVerifyResult verifySignatureBypass(SecurityAgentCandidate candidate,
                                                            SecurityAgentSourceReader.SourceFile source,
                                                            Window window,
                                                            int lineNumber) {
        boolean secureVerification = containsAny(window.text, SECURE_VERIFICATION_MARKERS);
        boolean trustObserved = containsAny(window.text, TRUST_MARKERS);
        boolean tokenContext = containsAny(window.text, TOKEN_CONTEXT_MARKERS);
        if (!tokenContext) {
            return inconclusive(candidate, "TOKEN_CONTEXT_MISSING",
                    "候选位置附近未观察到 Token / 签名上下文", Collections.singletonList("token-context"));
        }
        if (secureVerification) {
            return inconclusive(candidate, "TOKEN_VERIFICATION_PRESENT",
                    "候选位置附近存在显式验签或签名校验逻辑，当前 V0 不能直接判定绕过成立",
                    Collections.singletonList("verify-before-trust"));
        }
        if (!trustObserved) {
            return inconclusive(candidate, "TOKEN_TRUST_PATH_NOT_FOUND",
                    "候选位置附近未观察到将解析结果用于身份或权限信任的证据",
                    Collections.singletonList("claims-to-trust-path"));
        }
        Map<String, Object> facts = new LinkedHashMap<String, Object>();
        facts.put("signal", "token-signature-verification-bypass");
        facts.put("line", lineNumber);
        facts.put("tokenContext", true);
        facts.put("verificationObserved", false);
        facts.put("trustObserved", true);
        facts.put("window", window.redacted());
        return result(candidate, SecurityAgentVerificationStatus.VERIFIED.value(),
                SecurityAgentEvidenceLevel.E3.value(), "TOKEN_SIGNATURE_BYPASS_CONFIRMED",
                "Token 被解析后直接进入身份或权限信任路径，未观察到验签支配证据",
                facts, path(source, lineNumber, "TOKEN_PARSE"), limitations());
    }

    private SecurityAgentVerifyResult verifyUnsignedAlgorithm(SecurityAgentCandidate candidate,
                                                              SecurityAgentSourceReader.SourceFile source,
                                                              Window window,
                                                              int lineNumber) {
        boolean rejectionObserved = containsAny(window.text, REJECTION_MARKERS)
                && containsNoneToken(window.text);
        boolean secureVerification = containsAny(window.text, SECURE_VERIFICATION_MARKERS);
        if (rejectionObserved) {
            Map<String, Object> facts = new LinkedHashMap<String, Object>();
            facts.put("signal", "unsigned-token-algorithm-rejected");
            facts.put("line", lineNumber);
            facts.put("rejectionObserved", true);
            facts.put("window", window.redacted());
            return result(candidate, SecurityAgentVerificationStatus.DISPROVED.value(),
                    SecurityAgentEvidenceLevel.E3.value(), "TOKEN_UNSIGNED_ALGORITHM_REJECTED",
                    "代码显式拒绝 none / 无签名算法，原候选可被静态证据排除",
                    facts, path(source, lineNumber, "TOKEN_ALG_CHECK"), limitations());
        }
        if (secureVerification) {
            return inconclusive(candidate, "TOKEN_VERIFICATION_PRESENT",
                    "候选位置附近存在签名校验逻辑，当前 V0 不能直接判定算法降级成立",
                    Collections.singletonList("verify-before-algorithm-trust"));
        }
        Map<String, Object> facts = new LinkedHashMap<String, Object>();
        facts.put("signal", "token-unsigned-algorithm-allowed");
        facts.put("line", lineNumber);
        facts.put("rejectionObserved", false);
        facts.put("window", window.redacted());
        return result(candidate, SecurityAgentVerificationStatus.VERIFIED.value(),
                SecurityAgentEvidenceLevel.E3.value(), "TOKEN_UNSIGNED_ALGORITHM_ALLOWED",
                "代码允许 none / 无签名算法进入 Token 解析路径，未观察到拒绝分支",
                facts, path(source, lineNumber, "TOKEN_ALG_ALLOWED"), limitations());
    }

    private SecurityAgentVerifyResult verifyClaimValidation(SecurityAgentCandidate candidate,
                                                            SecurityAgentSourceReader.SourceFile source,
                                                            Window window,
                                                            int lineNumber) {
        boolean secureVerification = containsAny(window.text, SECURE_VERIFICATION_MARKERS);
        boolean trustObserved = containsAny(window.text, TRUST_MARKERS);
        boolean claimValidation = containsAny(window.text, CLAIM_VALIDATION_MARKERS);
        if (!secureVerification) {
            return inconclusive(candidate, "TOKEN_VERIFICATION_NOT_FOUND",
                    "候选附近未观察到验签入口，不能确认声明校验缺失路径",
                    Collections.singletonList("verify-before-claim-trust"));
        }
        if (!trustObserved) {
            return inconclusive(candidate, "TOKEN_TRUST_PATH_NOT_FOUND",
                    "候选位置附近未观察到将声明用于身份或权限信任的证据",
                    Collections.singletonList("claims-to-trust-path"));
        }
        Map<String, Object> facts = new LinkedHashMap<String, Object>();
        facts.put("signal", claimValidation
                ? "token-claim-validation-present"
                : "token-claim-validation-missing");
        facts.put("line", lineNumber);
        facts.put("verificationObserved", true);
        facts.put("trustObserved", true);
        facts.put("claimValidationObserved", claimValidation);
        facts.put("expectedClaims", Arrays.asList("exp", "iss", "aud"));
        facts.put("window", window.redacted());
        if (claimValidation) {
            return result(candidate, SecurityAgentVerificationStatus.DISPROVED.value(),
                    SecurityAgentEvidenceLevel.E3.value(), "TOKEN_CLAIM_VALIDATION_PRESENT",
                    "候选附近观察到声明校验逻辑，原缺失候选被排除",
                    facts, path(source, lineNumber, "TOKEN_CLAIM_CHECK"), limitations());
        }
        return result(candidate, SecurityAgentVerificationStatus.VERIFIED.value(),
                SecurityAgentEvidenceLevel.E3.value(), "TOKEN_CLAIM_VALIDATION_MISSING_CONFIRMED",
                "Token 验签后进入身份或权限信任路径，但未观察到 exp/iss/aud 等关键声明校验",
                facts, path(source, lineNumber, "TOKEN_CLAIM_CHECK"), limitations());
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
                Collections.singletonList("当前 V0 无法证明 Token / 签名路径的支配关系"));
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

    private List<Map<String, Object>> path(SecurityAgentSourceReader.SourceFile source,
                                           int lineNumber,
                                           String kind) {
        List<Map<String, Object>> path = new ArrayList<Map<String, Object>>();
        Map<String, Object> step = new LinkedHashMap<String, Object>();
        step.put("kind", kind);
        step.put("filePath", source.getPath());
        step.put("line", lineNumber);
        path.add(step);
        return path;
    }

    private List<String> limitations() {
        return Collections.singletonList("当前 V0 基于候选行附近窗口推断，未建模完整调用图和数据流");
    }

    private boolean containsAny(String value, String[] markers) {
        if (!StringUtils.hasText(value)) {
            return false;
        }
        String lower = value.toLowerCase(Locale.ROOT);
        for (String marker : markers) {
            if (lower.contains(marker)) {
                return true;
            }
        }
        return false;
    }

    private boolean containsNoneToken(String value) {
        if (!StringUtils.hasText(value)) {
            return false;
        }
        String lower = value.toLowerCase(Locale.ROOT);
        return lower.contains("none") && containsAny(value, TOKEN_CONTEXT_MARKERS);
    }

    private Window window(SecurityAgentSourceReader.SourceFile source,
                          int lineNumber,
                          int before,
                          int after) {
        List<String> lines = source.getLines();
        int start = Math.max(0, lineNumber - before - 1);
        int end = Math.min(lines.size() - 1, lineNumber + after - 1);
        StringBuilder builder = new StringBuilder();
        for (int i = start; i <= end; i++) {
            builder.append(lines.get(i)).append('\n');
        }
        return new Window(builder.toString(), start + 1, end + 1);
    }

    private SecurityAgentSourceReader.SourceFile findByPath(
            List<SecurityAgentSourceReader.SourceFile> sources, String path) {
        String normalized = SecurityAgentSourceReader.normalizePath(path);
        for (SecurityAgentSourceReader.SourceFile source : sources) {
            if (source.getPath().equals(normalized)
                    || source.getPath().endsWith("/" + normalized)
                    || normalized.endsWith("/" + source.getPath())) {
                return source;
            }
        }
        return null;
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

        private String redacted() {
            JSONObject json = new JSONObject();
            json.put("startLine", startLine);
            json.put("endLine", endLine);
            json.put("text", text.replaceAll("\"(?:\\\\.|[^\"\\\\])*\"", "\"\"")
                    .replaceAll("'(?:\\\\.|[^'\\\\])*'", "''"));
            return json.toJSONString();
        }
    }
}
