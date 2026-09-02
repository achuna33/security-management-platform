package com.codeaudit.code_audit_backend.agent;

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
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Component
public class CryptoPrivacyStaticVerifier implements SecurityAgentStaticVerifier {

    static final String QUERY_KEY = "CRYPTO_PRIVACY_STATIC_V0";
    static final String QUERY_VERSION = SecurityAgentVerificationPlanner.QUERY_PACK_VERSION;
    private static final int MAX_SOURCE_ENTRIES = 10000;
    private static final long MAX_SOURCE_BYTES = 2L * 1024L * 1024L;
    private static final Set<String> SOURCE_EXTENSIONS = Collections.unmodifiableSet(
            new LinkedHashSet<String>(Arrays.asList(".java", ".kt", ".groovy", ".js", ".jsx", ".ts", ".tsx", ".py")));
    private static final Pattern MASK_METHOD = Pattern.compile(
            "(?i)\\b((?:mask|masking|desensitize|desensitization|redact|hide)[A-Za-z0-9_$]*)\\s*\\(([^)]*)\\)");
    private static final Pattern SIGNATURE_METHOD = Pattern.compile(
            "(?i)\\b((?:verify|check|validate|isValid)[A-Za-z0-9_$]*Signature|signatureValid|validSignature)\\b");

    @Override
    public boolean supports(SecurityAgentCandidate candidate) {
        if (candidate == null || !SecurityAgentModules.CRYPTO_PRIVACY.equalsIgnoreCase(candidate.getModule())) {
            return false;
        }
        String ruleKey = candidate.getRuleKey();
        return ruleKey != null && (ruleKey.startsWith("CRYPTO_")
                || ruleKey.startsWith("PRIVACY_")
                || ruleKey.startsWith("SIGNATURE_"));
    }

    @Override
    public SecurityAgentVerifyResult verify(SecurityAgentAnalysisContext context,
                                            SecurityAgentCandidate candidate) throws Exception {
        if (context == null || context.getArtifactPath() == null || !Files.exists(context.getArtifactPath())) {
            return inconclusive(candidate, "MISSING_ARTIFACT",
                    "缺少制品路径，无法验证加密或脱敏路径", Collections.singletonList("artifactPath"));
        }
        List<SecurityAgentSourceReader.SourceFile> sources = SecurityAgentSourceReader.read(
                context.getArtifactPath(), SOURCE_EXTENSIONS, MAX_SOURCE_ENTRIES, MAX_SOURCE_BYTES);
        SecurityAgentSourceReader.SourceFile source = findByPath(sources, candidate.getFilePath());
        if (source == null) {
            return inconclusive(candidate, "SOURCE_NOT_FOUND",
                    "未找到候选源码文件，无法确认路径", Collections.singletonList(candidate.getFilePath()));
        }
        String ruleKey = candidate.getRuleKey();
        if ("PRIVACY_MASKING_NOOP".equals(ruleKey)) {
            return verifyMaskingNoop(candidate, source);
        }
        if ("PRIVACY_SENSITIVE_VALUE_LOGGED".equals(ruleKey)) {
            return verifySensitiveLogging(candidate, source);
        }
        if ("SIGNATURE_INVALID_INPUT_ACCEPTED".equals(ruleKey)) {
            return verifySignatureInvalidInput(candidate, source);
        }
        return verifyCrypto(candidate, source);
    }

    private SecurityAgentVerifyResult verifyMaskingNoop(SecurityAgentCandidate candidate,
                                                        SecurityAgentSourceReader.SourceFile source) {
        int lineNumber = candidate.getLineNumber() == null ? 1 : candidate.getLineNumber().intValue();
        MethodSlice method = findMethod(source, lineNumber);
        if (method == null) {
            return inconclusive(candidate, "MASK_METHOD_NOT_FOUND",
                    "未找到脱敏方法体，无法确认是否直接返回原值", Collections.singletonList(candidate.getFilePath()));
        }
        MaskFacts facts = analyzeMaskMethod(method);
        if (!facts.maskName) {
            return inconclusive(candidate, "MASK_METHOD_NOT_FOUND",
                    "候选位置附近未发现脱敏方法声明", Collections.singletonList("mask-method"));
        }
        if (facts.hasMaskingOperation) {
            return result(candidate, SecurityAgentVerificationStatus.DISPROVED.value(),
                    SecurityAgentEvidenceLevel.E3.value(), "PRIVACY_MASKING_PRESENT",
                    "脱敏方法包含实际掩码或替换逻辑，原空实现候选被排除",
                    facts("masking-operation-present", method, facts), path(source, method.startLine, "MASK"), limitations());
        }
        if (facts.returnsParameter) {
            return result(candidate, SecurityAgentVerificationStatus.VERIFIED.value(),
                    SecurityAgentEvidenceLevel.E3.value(), "PRIVACY_MASKING_NOOP_CONFIRMED",
                    "脱敏方法直接返回输入值，未观察到掩码逻辑",
                    facts("masking-noop", method, facts), path(source, method.startLine, "MASK"), limitations());
        }
        return inconclusive(candidate, "MASK_BODY_NOT_PROVEN",
                "未能证明脱敏方法直接返回原值，但也未找到足够的掩码证据",
                Collections.singletonList("return-original-value"));
    }

    private SecurityAgentVerifyResult verifySignatureInvalidInput(SecurityAgentCandidate candidate,
                                                                  SecurityAgentSourceReader.SourceFile source) {
        int lineNumber = candidate.getLineNumber() == null ? 1 : candidate.getLineNumber().intValue();
        MethodSlice method = findMethod(source, lineNumber);
        if (method == null) {
            return inconclusive(candidate, "SIGNATURE_METHOD_NOT_FOUND",
                    "未找到签名校验方法体，无法确认无效签名是否被接受",
                    Collections.singletonList(candidate.getFilePath()));
        }
        SignatureFacts facts = analyzeSignatureMethod(method);
        if (!facts.signatureMethod) {
            return inconclusive(candidate, "SIGNATURE_METHOD_NOT_FOUND",
                    "候选位置附近未发现签名校验方法声明", Collections.singletonList("signature-method"));
        }
        if (facts.hasVerificationOperation || facts.rejectsInvalid) {
            return result(candidate, SecurityAgentVerificationStatus.DISPROVED.value(),
                    SecurityAgentEvidenceLevel.E3.value(), "SIGNATURE_VERIFICATION_PRESENT",
                    "签名校验方法包含比对或拒绝分支，原无效签名接受候选被排除",
                    facts("signature-verification-present", method, facts),
                    path(source, method.startLine, "SIGNATURE_CHECK"), limitations());
        }
        if (facts.acceptsInvalid) {
            return result(candidate, SecurityAgentVerificationStatus.VERIFIED.value(),
                    SecurityAgentEvidenceLevel.E3.value(), "SIGNATURE_INVALID_INPUT_ACCEPTED_CONFIRMED",
                    "签名校验方法直接接受输入，未观察到 HMAC、摘要或常量时间比较",
                    facts("signature-invalid-input-accepted", method, facts),
                    path(source, method.startLine, "SIGNATURE_CHECK"), limitations());
        }
        return inconclusive(candidate, "SIGNATURE_BODY_NOT_PROVEN",
                "未能证明无效签名会被接受，但也未找到足够的校验证据",
                Collections.singletonList("signature-acceptance-path"));
    }

    private SecurityAgentVerifyResult verifySensitiveLogging(SecurityAgentCandidate candidate,
                                                             SecurityAgentSourceReader.SourceFile source) {
        int lineNumber = candidate.getLineNumber() == null ? 1 : candidate.getLineNumber().intValue();
        Window window = window(source, lineNumber, 6, 6);
        String text = window.text.toLowerCase(Locale.ROOT);
        if (!containsAny(text, new String[]{"log.info", "log.debug", "log.warn", "log.error",
                "logger.info", "logger.debug", "logger.warn", "logger.error", "system.out.print"})) {
            return inconclusive(candidate, "LOG_CALL_NOT_FOUND",
                    "候选附近未观察到日志调用", Collections.singletonList("logging-call"));
        }
        boolean redacted = text.contains("[redacted]") || text.contains("***") || text.contains("mask(");
        if (redacted) {
            return result(candidate, SecurityAgentVerificationStatus.DISPROVED.value(),
                    SecurityAgentEvidenceLevel.E3.value(), "PRIVACY_LOG_REDACTED",
                    "日志调用已明显脱敏，原敏感日志候选被排除",
                    facts("sensitive-log-redacted", source, window, lineNumber), path(source, lineNumber, "LOG"),
                    limitations());
        }
        return result(candidate, SecurityAgentVerificationStatus.VERIFIED.value(),
                SecurityAgentEvidenceLevel.E3.value(), "PRIVACY_SENSITIVE_VALUE_LOGGED_CONFIRMED",
                "日志调用直接引用敏感值或其原始变量，未观察到脱敏",
                facts("sensitive-value-logged", source, window, lineNumber), path(source, lineNumber, "LOG"),
                limitations());
    }

    private SecurityAgentVerifyResult verifyCrypto(SecurityAgentCandidate candidate,
                                                   SecurityAgentSourceReader.SourceFile source) {
        int lineNumber = candidate.getLineNumber() == null ? 1 : candidate.getLineNumber().intValue();
        Window window = window(source, lineNumber, 6, 6);
        String text = window.text.toLowerCase(Locale.ROOT);
        String ruleKey = candidate.getRuleKey();
        if ("CRYPTO_INSECURE_CIPHER".equals(ruleKey)) {
            if (text.contains("aes/gcm") || text.contains("chacha20-poly1305")) {
                return inconclusive(candidate, "SECURE_CIPHER_PRESENT",
                        "候选附近出现安全加密模式，当前 V0 不能直接下结论",
                        Collections.singletonList("cipher-window"));
            }
            return result(candidate, SecurityAgentVerificationStatus.VERIFIED.value(),
                    SecurityAgentEvidenceLevel.E3.value(), "CRYPTO_INSECURE_CIPHER_CONFIRMED",
                    "候选附近存在不安全或缺少完整性保护的加密转换",
                    facts("insecure-cipher", source, window, lineNumber), path(source, lineNumber, "CIPHER"),
                    limitations());
        }
        if ("CRYPTO_HARDCODED_KEY".equals(ruleKey) || "CRYPTO_STATIC_IV".equals(ruleKey)) {
            if (text.contains("getenv(") || text.contains("vault:") || text.contains("secret:")) {
                return inconclusive(candidate, "SECRET_EXTERNALIZED",
                        "候选附近出现外部 Secret 获取逻辑，当前 V0 不能直接判定硬编码成立",
                        Collections.singletonList("secret-externalization"));
            }
            return result(candidate, SecurityAgentVerificationStatus.VERIFIED.value(),
                    SecurityAgentEvidenceLevel.E3.value(), "CRYPTO_LITERAL_SECRET_CONFIRMED",
                    "候选附近存在字面量密钥或固定 IV/nonce",
                    facts("literal-secret", source, window, lineNumber), path(source, lineNumber, "SECRET"),
                    limitations());
        }
        if ("CRYPTO_WEAK_SECURITY_HASH".equals(ruleKey)) {
            return result(candidate, SecurityAgentVerificationStatus.VERIFIED.value(),
                    SecurityAgentEvidenceLevel.E3.value(), "CRYPTO_WEAK_HASH_CONFIRMED",
                    "候选附近使用弱安全哈希算法",
                    facts("weak-hash", source, window, lineNumber), path(source, lineNumber, "DIGEST"),
                    limitations());
        }
        if ("CRYPTO_PREDICTABLE_RANDOM".equals(ruleKey)) {
            return result(candidate, SecurityAgentVerificationStatus.VERIFIED.value(),
                    SecurityAgentEvidenceLevel.E3.value(), "CRYPTO_PREDICTABLE_RANDOM_CONFIRMED",
                    "候选附近在安全上下文中使用可预测随机数",
                    facts("predictable-random", source, window, lineNumber), path(source, lineNumber, "RANDOM"),
                    limitations());
        }
        return inconclusive(candidate, "UNSUPPORTED_CRYPTO_RULE",
                "当前规则未纳入 Crypto/Privacy 验证模板", Collections.singletonList(ruleKey));
    }

    private MaskFacts analyzeMaskMethod(MethodSlice method) {
        String body = method.body.toLowerCase(Locale.ROOT);
        String signature = method.signature.toLowerCase(Locale.ROOT);
        Matcher matcher = MASK_METHOD.matcher(method.signature);
        boolean name = matcher.find();
        String parameter = method.parameters.isEmpty() ? null : method.parameters.get(0);
        boolean hasMaskingOperation = body.contains("substring(")
                || body.contains("replace(")
                || body.contains("replaceall(")
                || body.contains("charat(")
                || body.contains("repeat(")
                || body.contains("maskutil")
                || body.contains("desensit");
        boolean returnsParameter = StringUtils.hasText(parameter)
                && body.contains("return " + parameter.toLowerCase(Locale.ROOT) + ";");
        return new MaskFacts(name || signature.contains("mask")
                || signature.contains("desensit"), hasMaskingOperation, returnsParameter);
    }

    private SignatureFacts analyzeSignatureMethod(MethodSlice method) {
        String body = method.body.toLowerCase(Locale.ROOT);
        String compact = body.replaceAll("\\s+", "");
        String signature = method.signature.toLowerCase(Locale.ROOT);
        boolean name = SIGNATURE_METHOD.matcher(method.signature).find()
                || signature.contains("signature");
        boolean hasVerificationOperation = compact.contains(".equals(")
                || compact.contains("messagedigest.isequal(")
                || compact.contains("mac.getinstance(")
                || compact.contains(".dofinal(")
                || compact.contains("hmac")
                || compact.contains("signature.getinstance(")
                || compact.contains(".verify(");
        boolean rejectsInvalid = compact.contains("returnfalse;")
                || compact.contains("thrownew")
                || compact.contains("reject")
                || compact.contains("invalidsignature");
        boolean acceptsInvalid = compact.contains("returntrue;")
                && !hasVerificationOperation
                && !rejectsInvalid;
        return new SignatureFacts(name, acceptsInvalid, hasVerificationOperation, rejectsInvalid);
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
                Collections.singletonList("当前 V0 无法证明完整加密或脱敏路径"));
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

    private Map<String, Object> facts(String signal,
                                      MethodSlice method,
                                      MaskFacts maskFacts) {
        Map<String, Object> facts = new LinkedHashMap<String, Object>();
        facts.put("signal", signal);
        facts.put("method", method.methodName());
        facts.put("returnsParameter", maskFacts.returnsParameter);
        facts.put("hasMaskingOperation", maskFacts.hasMaskingOperation);
        facts.put("window", method.signature);
        return facts;
    }

    private Map<String, Object> facts(String signal,
                                      MethodSlice method,
                                      SignatureFacts signatureFacts) {
        Map<String, Object> facts = new LinkedHashMap<String, Object>();
        facts.put("signal", signal);
        facts.put("method", method.methodName());
        facts.put("acceptsInvalidSignature", signatureFacts.acceptsInvalid);
        facts.put("hasVerificationOperation", signatureFacts.hasVerificationOperation);
        facts.put("rejectsInvalidSignature", signatureFacts.rejectsInvalid);
        facts.put("window", method.signature);
        return facts;
    }

    private Map<String, Object> facts(String signal,
                                      SecurityAgentSourceReader.SourceFile source,
                                      Window window,
                                      int lineNumber) {
        Map<String, Object> facts = new LinkedHashMap<String, Object>();
        facts.put("signal", signal);
        facts.put("line", lineNumber);
        facts.put("filePath", source.getPath());
        facts.put("window", window.redacted());
        return facts;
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
        for (String marker : markers) {
            if (value.contains(marker)) {
                return true;
            }
        }
        return false;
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

    private MethodSlice findMethod(SecurityAgentSourceReader.SourceFile source, int lineNumber) {
        List<String> lines = source.getLines();
        int lineIndex = Math.max(0, lineNumber - 1);
        for (int i = lineIndex; i >= 0; i--) {
            String trimmed = lines.get(i).trim();
            if (!trimmed.contains("(") || trimmed.startsWith("@") || trimmed.startsWith("if ")
                    || trimmed.startsWith("if(") || trimmed.startsWith("for ")
                    || trimmed.startsWith("while ")) {
                continue;
            }
            int end = findBodyEnd(lines, i);
            if (end < 0 || end < lineIndex) {
                continue;
            }
            StringBuilder body = new StringBuilder();
            for (int j = i; j <= end; j++) {
                body.append(lines.get(j)).append('\n');
            }
            return new MethodSlice(i + 1, end + 1, lines.get(i), body.toString(),
                    parameterNames(lines.get(i)));
        }
        return null;
    }

    private int findBodyEnd(List<String> lines, int start) {
        int depth = 0;
        boolean started = false;
        for (int i = start; i < lines.size(); i++) {
            String line = lines.get(i);
            for (int c = 0; c < line.length(); c++) {
                char ch = line.charAt(c);
                if (ch == '{') {
                    depth++;
                    started = true;
                } else if (ch == '}') {
                    depth--;
                    if (started && depth <= 0) {
                        return i;
                    }
                }
            }
        }
        return -1;
    }

    private List<String> parameterNames(String signature) {
        int start = signature.indexOf('(');
        int end = signature.indexOf(')', start + 1);
        if (start < 0 || end < 0) {
            return Collections.emptyList();
        }
        String raw = signature.substring(start + 1, end).trim();
        if (!StringUtils.hasText(raw)) {
            return Collections.emptyList();
        }
        List<String> params = new ArrayList<String>();
        for (String part : raw.split(",")) {
            String[] tokens = part.trim().split("\\s+");
            if (tokens.length > 0) {
                params.add(tokens[tokens.length - 1].replace("...", ""));
            }
        }
        return params;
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

    private static final class MethodSlice {
        private final int startLine;
        private final int endLine;
        private final String signature;
        private final String body;
        private final List<String> parameters;

        private MethodSlice(int startLine, int endLine, String signature, String body, List<String> parameters) {
            this.startLine = startLine;
            this.endLine = endLine;
            this.signature = signature;
            this.body = body;
            this.parameters = parameters;
        }

        private String methodName() {
            int paren = signature.indexOf('(');
            if (paren <= 0) {
                return signature;
            }
            String left = signature.substring(0, paren).trim();
            String[] parts = left.split("\\s+");
            return parts.length == 0 ? signature : parts[parts.length - 1];
        }
    }

    private static final class MaskFacts {
        private final boolean maskName;
        private final boolean hasMaskingOperation;
        private final boolean returnsParameter;

        private MaskFacts(boolean maskName, boolean hasMaskingOperation, boolean returnsParameter) {
            this.maskName = maskName;
            this.hasMaskingOperation = hasMaskingOperation;
            this.returnsParameter = returnsParameter;
        }
    }

    private static final class SignatureFacts {
        private final boolean signatureMethod;
        private final boolean acceptsInvalid;
        private final boolean hasVerificationOperation;
        private final boolean rejectsInvalid;

        private SignatureFacts(boolean signatureMethod,
                               boolean acceptsInvalid,
                               boolean hasVerificationOperation,
                               boolean rejectsInvalid) {
            this.signatureMethod = signatureMethod;
            this.acceptsInvalid = acceptsInvalid;
            this.hasVerificationOperation = hasVerificationOperation;
            this.rejectsInvalid = rejectsInvalid;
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
