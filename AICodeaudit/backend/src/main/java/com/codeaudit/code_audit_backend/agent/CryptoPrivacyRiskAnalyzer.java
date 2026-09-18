package com.codeaudit.code_audit_backend.agent;

import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Component
public class CryptoPrivacyRiskAnalyzer implements SecurityAgentAnalyzer {

    private static final int MAX_ENTRIES = 10000;
    private static final long MAX_SOURCE_BYTES = 2L * 1024L * 1024L;
    private static final Set<String> SOURCE_EXTENSIONS = Collections.unmodifiableSet(
            new java.util.LinkedHashSet<String>(Arrays.asList(
                    ".java", ".kt", ".groovy", ".js", ".jsx", ".ts", ".tsx", ".py")));
    private static final Pattern CIPHER = Pattern.compile(
            "Cipher\\.getInstance\\s*\\(\\s*[\"']([^\"']+)[\"']");
    private static final Pattern DIGEST = Pattern.compile(
            "MessageDigest\\.getInstance\\s*\\(\\s*[\"']([^\"']+)[\"']");
    private static final Pattern LITERAL_KEY = Pattern.compile(
            "(?:SecretKeySpec|IvParameterSpec|hmacShaKeyFor|setSigningKey)\\s*\\("
                    + "\\s*[\"']([^\"']+)[\"']");
    private static final Pattern JWT_DECODE = Pattern.compile(
            "(?:(?:JWT\\.decode|(?:SignedJWT|PlainJWT|JWSObject)\\.parse)\\s*\\("
                    + "|parseClaimsJwt\\s*\\("
                    + "|verifySignature\\s*[=:]\\s*false)",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern TOKEN_VERIFY = Pattern.compile(
            "(?:\\.verify\\s*\\(|parseClaimsJws\\s*\\(|parserBuilder\\s*\\(|JWT\\.require\\s*\\()",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern ALGORITHM_NONE = Pattern.compile(
            "(?:Algorithm\\.none\\s*\\(|[\"']none[\"'])", Pattern.CASE_INSENSITIVE);
    private static final Pattern MASK_METHOD = Pattern.compile(
            "(?i)\\b((?:mask|masking|desensitize|desensitization|redact|hide)"
                    + "[A-Za-z0-9_$]*)\\s*\\(([^)]*)\\)");
    private static final Pattern SIGNATURE_VERIFY_METHOD = Pattern.compile(
            "(?i)\\b(?:public\\s+|protected\\s+|private\\s+)?(?:static\\s+)?(?:boolean|Boolean)\\s+"
                    + "((?:verify|check|validate|isValid)[A-Za-z0-9_$]*Signature|signatureValid|validSignature)"
                    + "\\s*\\(([^)]*)\\)");

    @Override
    public String module() {
        return SecurityAgentModules.CRYPTO_PRIVACY;
    }

    @Override
    public List<SecurityAgentCandidate> analyze(SecurityAgentAnalysisContext context) throws Exception {
        List<SecurityAgentSourceReader.SourceFile> sources = SecurityAgentSourceReader.read(
                context.getArtifactPath(), SOURCE_EXTENSIONS, MAX_ENTRIES, MAX_SOURCE_BYTES);
        LinkedHashMap<String, SecurityAgentCandidate> findings =
                new LinkedHashMap<String, SecurityAgentCandidate>();
        for (SecurityAgentSourceReader.SourceFile source : sources) {
            analyzeLineSignals(context, source, findings);
            analyzeMaskingMethods(context, source, findings);
            analyzeSignatureMethods(context, source, findings);
        }
        return new ArrayList<SecurityAgentCandidate>(findings.values());
    }

    private void analyzeLineSignals(SecurityAgentAnalysisContext context,
                                    SecurityAgentSourceReader.SourceFile source,
                                    Map<String, SecurityAgentCandidate> findings) {
        List<String> lines = source.getLines();
        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i);
            String window = join(lines, Math.max(0, i - 6), Math.min(lines.size() - 1, i + 6));
            analyzeCipher(context, source, findings, line, i + 1);
            analyzeDigest(context, source, findings, line, window, i + 1);
            analyzeHardcodedKey(context, source, findings, line, i + 1);
            analyzeTokenVerification(context, source, findings, line, window, i + 1);
            analyzePredictableRandom(context, source, findings, line, window, i + 1);
            analyzeSensitiveLogging(context, source, findings, line, i + 1);
        }
    }

    private void analyzeCipher(SecurityAgentAnalysisContext context,
                               SecurityAgentSourceReader.SourceFile source,
                               Map<String, SecurityAgentCandidate> findings,
                               String line,
                               int lineNumber) {
        Matcher matcher = CIPHER.matcher(line);
        if (!matcher.find()) {
            return;
        }
        String transformation = matcher.group(1).trim();
        String upper = transformation.toUpperCase(Locale.ROOT);
        boolean insecure = upper.startsWith("DES")
                || upper.startsWith("RC4")
                || upper.startsWith("ARCFOUR")
                || upper.startsWith("BLOWFISH")
                || upper.startsWith("AES/ECB");
        if (!insecure) {
            return;
        }
        Map<String, Object> evidence = SecurityAgentCandidateSupport.evidence(
                "insecure-cipher-transformation", lineNumber);
        evidence.put("transformation", transformation);
        add(findings, SecurityAgentCandidateSupport.candidate(
                context, module(), "CRYPTO_INSECURE_CIPHER",
                source.getPath(), lineNumber, "cipher|" + transformation + "|" + lineNumber,
                "使用不安全或缺少完整性保护的加密算法",
                "HIGH", 0.97D,
                "代码使用 DES、RC4、Blowfish 或 AES/ECB 等不安全加密方案，"
                        + "可能导致明文模式泄露、密文篡改或低成本破解。",
                "改用带认证的现代算法，如 AES-GCM 或 ChaCha20-Poly1305，并为每次加密生成唯一随机 nonce。",
                evidence));
    }

    private void analyzeDigest(SecurityAgentAnalysisContext context,
                               SecurityAgentSourceReader.SourceFile source,
                               Map<String, SecurityAgentCandidate> findings,
                               String line,
                               String window,
                               int lineNumber) {
        Matcher matcher = DIGEST.matcher(line);
        if (!matcher.find()) {
            return;
        }
        String algorithm = matcher.group(1).trim();
        String upper = algorithm.toUpperCase(Locale.ROOT).replace("-", "");
        if (!"MD5".equals(upper) && !"SHA1".equals(upper)) {
            return;
        }
        if (!hasSecurityContext(window, source.getPath())) {
            return;
        }
        Map<String, Object> evidence = SecurityAgentCandidateSupport.evidence(
                "weak-security-digest", lineNumber);
        evidence.put("algorithm", algorithm);
        add(findings, SecurityAgentCandidateSupport.candidate(
                context, module(), "CRYPTO_WEAK_SECURITY_HASH",
                source.getPath(), lineNumber, "digest|" + algorithm + "|" + lineNumber,
                "安全逻辑使用弱哈希算法",
                "MEDIUM", 0.86D,
                "认证、口令、Token 或签名相关上下文中使用 MD5/SHA-1，抗碰撞或抗暴力破解能力不足。",
                "口令使用 Argon2、scrypt、PBKDF2 或 bcrypt；签名和完整性校验使用 SHA-256 及以上的安全方案。",
                evidence));
    }

    private void analyzeHardcodedKey(SecurityAgentAnalysisContext context,
                                     SecurityAgentSourceReader.SourceFile source,
                                     Map<String, SecurityAgentCandidate> findings,
                                     String line,
                                     int lineNumber) {
        Matcher matcher = LITERAL_KEY.matcher(line);
        if (!matcher.find()) {
            return;
        }
        Map<String, Object> evidence = SecurityAgentCandidateSupport.evidence(
                line.contains("IvParameterSpec") ? "static-iv-literal" : "hardcoded-key-literal",
                lineNumber);
        evidence.put("value", "[REDACTED]");
        String rule = line.contains("IvParameterSpec")
                ? "CRYPTO_STATIC_IV"
                : "CRYPTO_HARDCODED_KEY";
        String title = line.contains("IvParameterSpec")
                ? "加密逻辑使用固定 IV 或 nonce"
                : "加密或 Token 密钥硬编码";
        String description = line.contains("IvParameterSpec")
                ? "固定 IV/nonce 会破坏加密方案的随机性要求，导致相同明文产生可关联密文，"
                        + "在 GCM 等模式下还可能危及密钥安全。"
                : "密钥以字面量形式写入源码，可通过代码仓库、构建产物或反编译直接获取。";
        String recommendation = line.contains("IvParameterSpec")
                ? "为每次加密生成满足算法长度要求的随机 IV/nonce，并与密文一起存储；禁止重复使用。"
                : "将密钥迁移到 KMS、Vault 或受控 Secret，限制读取权限并轮换已暴露密钥。";
        add(findings, SecurityAgentCandidateSupport.candidate(
                context, module(), rule,
                source.getPath(), lineNumber, rule + "|" + lineNumber,
                title, "HIGH", 0.99D,
                description, recommendation, evidence));
    }

    private void analyzeTokenVerification(SecurityAgentAnalysisContext context,
                                          SecurityAgentSourceReader.SourceFile source,
                                          Map<String, SecurityAgentCandidate> findings,
                                          String line,
                                          String window,
                                          int lineNumber) {
        if (ALGORITHM_NONE.matcher(line).find() && hasTokenContext(window)) {
            Map<String, Object> evidence = SecurityAgentCandidateSupport.evidence(
                    "unsigned-token-algorithm", lineNumber);
            evidence.put("algorithm", "none");
            add(findings, SecurityAgentCandidateSupport.candidate(
                    context, module(), "TOKEN_UNSIGNED_ALGORITHM_ALLOWED",
                    source.getPath(), lineNumber, "token-algorithm-none|" + lineNumber,
                    "Token 接受无签名算法",
                    "CRITICAL", 0.99D,
                    "Token 逻辑允许 none/无签名算法，攻击者可能自行构造身份和权限声明。",
                    "固定允许的签名算法和密钥来源，拒绝 none 及算法降级，并验证 issuer、audience 和有效期。",
                    evidence));
        }
        if (TOKEN_VERIFY.matcher(line).find()
                && hasTokenContext(window)
                && hasTokenTrustContext(window)
                && !hasClaimValidationContext(window)) {
            Map<String, Object> evidence = SecurityAgentCandidateSupport.evidence(
                    "token-claims-trusted-without-required-claim-validation", lineNumber);
            evidence.put("verification", "observed");
            evidence.put("missingClaims", Arrays.asList("exp", "iss", "aud"));
            add(findings, SecurityAgentCandidateSupport.candidate(
                    context, module(), "TOKEN_CLAIM_VALIDATION_MISSING",
                    source.getPath(), lineNumber, "token-claim-validation-missing|" + lineNumber,
                    "Token 验签后缺少关键声明校验",
                    "HIGH", 0.90D,
                    "Token 虽然存在验签调用，但未观察到有效期、签发者或受众等关键声明校验，"
                            + "可能导致过期、跨系统或跨租户 Token 被业务信任。",
                    "在验签流程中显式校验 exp、iss、aud 以及必要业务声明，失败时立即拒绝并记录审计事件。",
                    evidence));
        }
        if (!JWT_DECODE.matcher(line).find()) {
            return;
        }
        // nimbus/JJWT 的 parse/parseClaimsJwt 不含验签语义；同窗口已出现显式 verify 调用时不报
        if (line.contains("parse(") && window != null
                && (window.contains(".verify(") || window.contains("JWSVerifier"))) {
            return;
        }
        Map<String, Object> evidence = SecurityAgentCandidateSupport.evidence(
                "token-decoded-without-signature-verification", lineNumber);
        evidence.put("verification", "not-observed");
        add(findings, SecurityAgentCandidateSupport.candidate(
                context, module(), "TOKEN_SIGNATURE_VERIFICATION_BYPASS",
                source.getPath(), lineNumber, "token-decode-without-verify|" + lineNumber,
                "Token 被解析但未验证签名",
                "CRITICAL", 0.98D,
                "代码使用仅解码或明确关闭验签的 API 读取 Token 声明，攻击者可能伪造用户身份和权限。",
                "使用库提供的 verify/parser 验签流程，固定算法并校验签名、有效期、签发者、受众和必要声明。",
                evidence));
    }

    private void analyzePredictableRandom(SecurityAgentAnalysisContext context,
                                          SecurityAgentSourceReader.SourceFile source,
                                          Map<String, SecurityAgentCandidate> findings,
                                          String line,
                                          String window,
                                          int lineNumber) {
        if (!line.contains("new Random(") && !line.contains("Math.random(")) {
            return;
        }
        if (!hasSecurityContext(window, source.getPath())) {
            return;
        }
        Map<String, Object> evidence = SecurityAgentCandidateSupport.evidence(
                "predictable-random-security-value", lineNumber);
        evidence.put("randomSource", line.contains("Math.random(") ? "Math.random" : "java.util.Random");
        add(findings, SecurityAgentCandidateSupport.candidate(
                context, module(), "CRYPTO_PREDICTABLE_RANDOM",
                source.getPath(), lineNumber, "predictable-random|" + lineNumber,
                "安全敏感值使用可预测随机数",
                "HIGH", 0.91D,
                "Token、验证码、密钥或 nonce 相关上下文使用普通伪随机数，输出可能被推测或重放。",
                "使用 SecureRandom 或平台密码学安全随机源，并确保足够熵和不可预测性。",
                evidence));
    }

    private void analyzeSensitiveLogging(SecurityAgentAnalysisContext context,
                                         SecurityAgentSourceReader.SourceFile source,
                                         Map<String, SecurityAgentCandidate> findings,
                                         String line,
                                         int lineNumber) {
        String lower = line.toLowerCase(Locale.ROOT);
        boolean loggingCall = lower.contains("log.info(")
                || lower.contains("log.debug(")
                || lower.contains("log.warn(")
                || lower.contains("log.error(")
                || lower.contains("logger.info(")
                || lower.contains("logger.debug(")
                || lower.contains("logger.warn(")
                || lower.contains("logger.error(")
                || lower.contains("system.out.print");
        if (!loggingCall) {
            return;
        }
        String codeOnly = stripStringLiterals(line).toLowerCase(Locale.ROOT);
        String sensitive = firstSensitiveIdentifier(codeOnly);
        if (!StringUtils.hasText(sensitive)) {
            return;
        }
        Map<String, Object> evidence = SecurityAgentCandidateSupport.evidence(
                "sensitive-value-logged", lineNumber);
        evidence.put("dataType", sensitive);
        evidence.put("value", "[REDACTED]");
        add(findings, SecurityAgentCandidateSupport.candidate(
                context, module(), "PRIVACY_SENSITIVE_VALUE_LOGGED",
                source.getPath(), lineNumber, "sensitive-log|" + sensitive + "|" + lineNumber,
                "敏感数据可能被写入日志",
                "HIGH", 0.94D,
                "日志调用直接引用口令、Token、密钥、授权头或身份数据变量，可能造成二次扩散和长期留存。",
                "删除敏感字段日志；确需排障时只记录不可逆摘要、请求 ID 或经过批准的局部脱敏值。",
                evidence));
    }

    private void analyzeMaskingMethods(SecurityAgentAnalysisContext context,
                                       SecurityAgentSourceReader.SourceFile source,
                                       Map<String, SecurityAgentCandidate> findings) {
        List<String> lines = source.getLines();
        for (int i = 0; i < lines.size(); i++) {
            Matcher method = MASK_METHOD.matcher(lines.get(i));
            if (!method.find()) {
                continue;
            }
            String methodName = method.group(1);
            String parameter = resolveFirstParameterName(method.group(2));
            if (!StringUtils.hasText(parameter)) {
                continue;
            }
            int end = findMethodBodyEnd(lines, i);
            String body = join(lines, i, end);
            Pattern directReturn = Pattern.compile(
                    "(?m)\\breturn\\s+" + Pattern.quote(parameter) + "\\s*;");
            if (!directReturn.matcher(body).find() || containsMaskingOperation(body, parameter)) {
                continue;
            }
            Map<String, Object> evidence = SecurityAgentCandidateSupport.evidence(
                    "masking-method-returns-original-value", i + 1);
            evidence.put("method", methodName);
            evidence.put("returnedValue", "[REDACTED]");
            add(findings, SecurityAgentCandidateSupport.candidate(
                    context, module(), "PRIVACY_MASKING_NOOP",
                    source.getPath(), i + 1, "mask-noop|" + methodName + "|" + (i + 1),
                    "脱敏方法直接返回原始数据",
                    "HIGH", 0.97D,
                    "名称表明用于脱敏或隐藏数据的方法直接返回输入值，调用方会误以为数据已经安全处理。",
                "实现不可逆或最小披露的脱敏规则，并为短值、空值、Unicode 和边界长度增加单元测试。",
                    evidence));
        }
    }

    private void analyzeSignatureMethods(SecurityAgentAnalysisContext context,
                                         SecurityAgentSourceReader.SourceFile source,
                                         Map<String, SecurityAgentCandidate> findings) {
        List<String> lines = source.getLines();
        for (int i = 0; i < lines.size(); i++) {
            Matcher method = SIGNATURE_VERIFY_METHOD.matcher(lines.get(i));
            if (!method.find() || !hasSignatureParameter(method.group(2))) {
                continue;
            }
            int end = findMethodBodyEnd(lines, i);
            String body = join(lines, i, end);
            String compact = body.toLowerCase(Locale.ROOT).replaceAll("\\s+", "");
            boolean acceptsInvalid = compact.contains("returntrue;")
                    && !compact.contains("returnfalse;")
                    && !containsSignatureVerificationOperation(compact);
            if (!acceptsInvalid) {
                continue;
            }
            Map<String, Object> evidence = SecurityAgentCandidateSupport.evidence(
                    "signature-invalid-input-accepted", i + 1);
            evidence.put("method", method.group(1));
            evidence.put("invalidSignatureAccepted", true);
            add(findings, SecurityAgentCandidateSupport.candidate(
                    context, module(), "SIGNATURE_INVALID_INPUT_ACCEPTED",
                    source.getPath(), i + 1, "signature-invalid-input|" + method.group(1) + "|" + (i + 1),
                    "签名校验方法接受无效签名",
                    "CRITICAL", 0.96D,
                    "签名校验方法在未观察到 HMAC、摘要比对或常量时间比较的情况下接受签名，"
                            + "可能导致请求正文、回调通知或 Token 外部签名被绕过。",
                    "使用服务端密钥重新计算签名，并通过常量时间比较校验；无效、缺失或格式错误的签名必须拒绝。",
                    evidence));
        }
    }

    private boolean containsMaskingOperation(String body, String parameter) {
        String lower = body.toLowerCase(Locale.ROOT);
        return lower.contains("substring(")
                || lower.contains("replace(")
                || lower.contains("replaceall(")
                || lower.contains("charat(")
                || lower.contains("repeat(")
                || lower.contains("maskutil")
                || lower.contains("desensit");
    }

    private boolean hasSignatureParameter(String parameters) {
        if (!StringUtils.hasText(parameters)) {
            return false;
        }
        String lower = parameters.toLowerCase(Locale.ROOT);
        return lower.contains("signature") || lower.contains("sign") || lower.contains("sig");
    }

    private boolean containsSignatureVerificationOperation(String compactBody) {
        return compactBody.contains(".equals(")
                || compactBody.contains("messagedigest.isequal(")
                || compactBody.contains("mac.getinstance(")
                || compactBody.contains(".dofinal(")
                || compactBody.contains("hmac")
                || compactBody.contains("signature.getinstance(")
                || compactBody.contains(".verify(");
    }

    private int findMethodBodyEnd(List<String> lines, int start) {
        int max = Math.min(lines.size() - 1, start + 100);
        int depth = 0;
        boolean opened = false;
        for (int i = start; i <= max; i++) {
            String line = stripStringLiterals(lines.get(i)).replaceAll("//.*$", "");
            for (int c = 0; c < line.length(); c++) {
                if (line.charAt(c) == '{') {
                    depth++;
                    opened = true;
                } else if (line.charAt(c) == '}') {
                    depth--;
                    if (opened && depth <= 0) {
                        return i;
                    }
                }
            }
        }
        return max;
    }

    private String resolveFirstParameterName(String parameters) {
        if (!StringUtils.hasText(parameters)) {
            return null;
        }
        String first = parameters.split(",")[0].trim();
        String withoutAnnotations = first.replaceAll("@[A-Za-z0-9_$.]+(?:\\([^)]*\\))?\\s*", "");
        String[] tokens = withoutAnnotations.split("\\s+");
        if (tokens.length == 0) {
            return null;
        }
        String candidate = tokens[tokens.length - 1].replaceAll("[^A-Za-z0-9_$]", "");
        return StringUtils.hasText(candidate) ? candidate : null;
    }

    private boolean hasSecurityContext(String window, String path) {
        String lower = (window + " " + path).toLowerCase(Locale.ROOT);
        String[] terms = {
                "password", "passwd", "secret", "token", "jwt", "auth", "signature",
                "signing", "credential", "key", "nonce", "otp", "captcha", "session"
        };
        for (String term : terms) {
            if (lower.contains(term)) {
                return true;
            }
        }
        return false;
    }

    private boolean hasTokenContext(String window) {
        String lower = window.toLowerCase(Locale.ROOT);
        return lower.contains("jwt") || lower.contains("token") || lower.contains("claim");
    }

    private boolean hasTokenTrustContext(String window) {
        String lower = window.toLowerCase(Locale.ROOT);
        return lower.contains("getsubject")
                || lower.contains("getclaims")
                || lower.contains("getauthorities")
                || lower.contains("setauthentication")
                || lower.contains("securitycontextholder")
                || lower.contains("principal")
                || lower.contains("authenticated");
    }

    private boolean hasClaimValidationContext(String window) {
        String lower = window.toLowerCase(Locale.ROOT);
        String[] markers = {
                "withissuer", "requireissuer", "validateissuer", "issuer(",
                "withaudience", "requireaudience", "validateaudience", "audience(",
                "getexpiresat", "getexpiration", "requireexpiration", "validateexpiration",
                "acceptleeway", "acceptnotbefore", "acceptexpiresat", "exp", "iss", "aud"
        };
        for (String marker : markers) {
            if (lower.contains(marker)) {
                return true;
            }
        }
        return false;
    }

    private String firstSensitiveIdentifier(String codeOnly) {
        String[] identifiers = {
                "password", "passwd", "pwd", "token", "accesstoken", "refreshtoken",
                "secret", "privatekey", "apikey", "authorization", "idcard", "identitynumber"
        };
        for (String identifier : identifiers) {
            if (Pattern.compile("\\b" + identifier + "\\b", Pattern.CASE_INSENSITIVE)
                    .matcher(codeOnly).find()) {
                return identifier;
            }
        }
        return null;
    }

    private String stripStringLiterals(String line) {
        if (line == null) {
            return "";
        }
        return line.replaceAll("\"(?:\\\\.|[^\"\\\\])*\"", "\"\"")
                .replaceAll("'(?:\\\\.|[^'\\\\])*'", "''");
    }

    private String join(List<String> lines, int start, int end) {
        StringBuilder builder = new StringBuilder();
        for (int i = Math.max(0, start); i <= end && i < lines.size(); i++) {
            builder.append(lines.get(i)).append('\n');
        }
        return builder.toString();
    }

    private void add(Map<String, SecurityAgentCandidate> findings,
                     SecurityAgentCandidate candidate) {
        if (candidate != null && !findings.containsKey(candidate.getFingerprint())) {
            findings.put(candidate.getFingerprint(), candidate);
        }
    }
}
