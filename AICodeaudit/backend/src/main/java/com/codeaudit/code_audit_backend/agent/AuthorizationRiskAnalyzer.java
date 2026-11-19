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
public class AuthorizationRiskAnalyzer implements SecurityAgentAnalyzer {

    private static final int MAX_ENTRIES = 8000;
    private static final long MAX_SOURCE_BYTES = 2L * 1024L * 1024L;
    private static final Set<String> SOURCE_EXTENSIONS = Collections.unmodifiableSet(
            new java.util.LinkedHashSet<String>(Arrays.asList(".java", ".kt", ".groovy")));
    private static final Pattern METHOD_NAME = Pattern.compile(
            "\\b([A-Za-z_$][A-Za-z0-9_$]*)\\s*\\(");
    private static final Pattern ID_PARAMETER = Pattern.compile(
            "(?i)(?:@PathVariable|@RequestParam)[^,)]*?\\b"
                    + "([A-Za-z_$][A-Za-z0-9_$]*(?:Id|ID))\\b");
    private static final Pattern EXPLICIT_ID_PARAMETER = Pattern.compile(
            "(?i)\\b(projectId|userId|tenantId|accountId|resourceId|findingId|taskId|roleId)\\b");
    private static final String[] RESOURCE_OPERATION_MARKERS = {
            "findbyid(", "deletebyid(", "getbyid(", "loadbyid(",
            "findbyprojectid(", "findbyuserid(", "updatebyid(",
            "service.delete(", "service.update(", ".delete(", ".update(", ".remove("
    };
    private static final String[] MUTATION_OPERATION_MARKERS = {
            "deletebyid(", "updatebyid(", ".delete(", ".remove(", ".update(",
            ".save(", ".create(", ".persist(", ".patch("
    };
    private static final String[] READ_OPERATION_MARKERS = {
            "findbyid(", "getbyid(", "loadbyid(", "findbyprojectid(",
            "findbyuserid(", ".find(", ".get(", ".query(", ".list("
    };
    private static final String[] SWAGGER_ENDPOINT_MARKERS = {
            "/swagger-ui", "/swagger-ui.html", "/v3/api-docs", "/v2/api-docs",
            "/api-docs", "/swagger-resources", "/webjars", "/doc.html",
            "/swagger/"
    };
    private static final List<String> CONTROLLER_LOCAL_LIMITATIONS =
            Collections.unmodifiableList(Arrays.asList(
                    "当前为 Controller 局部启发式，未证明 Service/Repository 全路径授权语义",
                    "如授权逻辑封装在未命名为权限/租户/所有者校验的方法中，可能需要语义 Verify 阶段复核"));

    @Override
    public String module() {
        return SecurityAgentModules.AUTHZ;
    }

    @Override
    public List<SecurityAgentCandidate> analyze(SecurityAgentAnalysisContext context) throws Exception {
        List<SecurityAgentSourceReader.SourceFile> sources = SecurityAgentSourceReader.read(
                context.getArtifactPath(), SOURCE_EXTENSIONS, MAX_ENTRIES, MAX_SOURCE_BYTES);
        LinkedHashMap<String, SecurityAgentCandidate> findings =
                new LinkedHashMap<String, SecurityAgentCandidate>();
        for (SecurityAgentSourceReader.SourceFile source : sources) {
            analyzeSecurityConfiguration(context, source, findings);
            analyzeController(context, source, findings);
        }
        return new ArrayList<SecurityAgentCandidate>(findings.values());
    }

    private void analyzeSecurityConfiguration(SecurityAgentAnalysisContext context,
                                              SecurityAgentSourceReader.SourceFile source,
                                              Map<String, SecurityAgentCandidate> findings) {
        List<String> lines = source.getLines();
        for (int i = 0; i < lines.size(); i++) {
            String window = join(lines, i, Math.min(lines.size() - 1, i + 4));
            String compact = window.replaceAll("\\s+", "");
            String lowerCompact = compact.toLowerCase(Locale.ROOT);
            boolean broadMatcher = compact.contains("\"/**\"")
                    || compact.contains("\"/api/**\"")
                    || compact.contains("'/**'")
                    || compact.contains("'/api/**'");
            boolean bypass = compact.contains(".permitAll()")
                    || compact.contains("web.ignoring()")
                    || compact.contains(".ignoring().requestMatchers(");
            String swaggerEndpoint = swaggerEndpointMarker(lowerCompact);
            if (StringUtils.hasText(swaggerEndpoint) && bypass) {
                Map<String, Object> evidence = SecurityAgentCandidateSupport.evidence(
                        "swagger-endpoint-permit-all", i + 1);
                evidence.put("matcherScope", swaggerEndpoint);
                evidence.put("authorization", "bypassed");
                evidence.put("documentationFamily", swaggerDocumentationFamily(swaggerEndpoint));
                evidence.put("evidenceLevel", SecurityAgentEvidenceLevel.E2.value());
                add(findings, SecurityAgentCandidateSupport.candidate(
                        context, module(), "AUTHZ_SWAGGER_ENDPOINT_PERMIT_ALL",
                        source.getPath(), i + 1, swaggerEndpoint,
                        "Swagger/OpenAPI 文档路径被安全配置放行",
                        "HIGH", 0.90D,
                        "安全配置对 Swagger/OpenAPI/Knife4j 文档路径使用 permitAll/ignoring，"
                                + "可能使生产环境接口文档、模型参数和调试入口被未授权访问。",
                        "生产环境关闭文档入口；如必须保留，应通过认证、角色授权、网关策略和 IP 白名单限制访问。",
                        evidence));
            }
            if (!broadMatcher || !bypass) {
                continue;
            }
            Map<String, Object> evidence = SecurityAgentCandidateSupport.evidence(
                    "broad-security-matcher-bypass", i + 1);
            evidence.put("matcherScope", compact.contains("/api/**") ? "/api/**" : "/**");
            evidence.put("authorization", "bypassed");
            add(findings, SecurityAgentCandidateSupport.candidate(
                    context, module(), "AUTHZ_BROAD_MATCHER_PERMIT_ALL",
                    source.getPath(), i + 1, "broad-permit-all",
                    "安全规则对广泛接口范围直接放行",
                    "CRITICAL", 0.98D,
                    "安全配置对 /** 或 /api/** 等广泛路径使用 permitAll/ignoring，"
                            + "可能绕过统一身份认证和授权链路。",
                    "缩小公开路径范围，对业务 API 默认要求认证，并在敏感操作处执行角色及资源级授权。",
                    evidence));
        }
    }

    private String swaggerEndpointMarker(String lowerCompact) {
        if (!StringUtils.hasText(lowerCompact)) {
            return "";
        }
        for (String marker : SWAGGER_ENDPOINT_MARKERS) {
            if (lowerCompact.contains(marker)
                    && (!"/webjars".equals(marker)
                    || lowerCompact.contains("swagger")
                    || lowerCompact.contains("knife4j")
                    || lowerCompact.contains("api-docs"))) {
                return marker;
            }
        }
        return "";
    }

    private String swaggerDocumentationFamily(String endpoint) {
        String value = endpoint == null ? "" : endpoint.toLowerCase(Locale.ROOT);
        if (value.contains("doc.html")) {
            return "knife4j";
        }
        if (value.contains("api-docs")) {
            return "openapi";
        }
        if (value.contains("swagger")) {
            return "swagger";
        }
        return "swagger-static-resource";
    }

    private void analyzeController(SecurityAgentAnalysisContext context,
                                   SecurityAgentSourceReader.SourceFile source,
                                   Map<String, SecurityAgentCandidate> findings) {
        String content = source.getContent();
        if (!content.contains("@RestController") && !content.contains("@Controller")) {
            return;
        }
        List<String> lines = source.getLines();
        String classAuthorization = resolveClassAuthorization(lines);
        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i);
            if (!isMappingAnnotation(line)) {
                continue;
            }
            int signatureEnd = findMethodSignatureEnd(lines, i);
            if (signatureEnd < 0) {
                continue;
            }
            String signature = join(lines, i, signatureEnd);
            if (signature.contains(" class ") || signature.contains(" interface ")) {
                continue;
            }
            String methodName = resolveMethodName(lines.get(signatureEnd));
            if (!StringUtils.hasText(methodName)) {
                continue;
            }
            int bodyEnd = findMethodBodyEnd(lines, signatureEnd);
            String body = join(lines, signatureEnd, bodyEnd);
            String annotationWindow = join(lines, Math.max(0, i - 10), signatureEnd);
            String authorization = classAuthorization + "\n" + annotationWindow;
            boolean strongAuthorization = hasStrongAuthorization(authorization);
            boolean accessCheck = hasResourceAccessCheck(body);
            String idParameter = resolveIdParameter(signature);
            AuthzLocation resourceLocation = findResourceOperationLine(
                    lines, signatureEnd, bodyEnd, idParameter);
            boolean resourceAccess = StringUtils.hasText(idParameter)
                    && (resourceLocation.isPresent()
                    || bodyReferencesResource(body, idParameter));
            boolean stateChanging = isStateChangingMapping(line);
            boolean sensitiveEndpoint = isSensitiveEndpoint(signature, methodName);
            String mapping = mappingType(line);

            if (StringUtils.hasText(idParameter) && resourceAccess) {
                int sinkLine = resourceLocation.lineOr(i + 1);
                Map<String, Object> evidence = SecurityAgentCandidateSupport.evidence(
                        "resource-id-without-scope-check", sinkLine);
                addLocationEvidence(evidence, i + 1, sinkLine, signatureEnd + 1,
                        bodyEnd + 1, methodName, mapping, authorization);
                evidence.put("resourceParameter", idParameter);
                evidence.put("authorizationObserved", strongAuthorization || accessCheck);
                evidence.put("requiredDimensions", java.util.Arrays.asList("OBJECT", "TENANT"));
                addSinkEvidence(evidence, resourceLocation);
                add(findings, SecurityAgentCandidateSupport.candidate(
                        context, module(), "AUTHZ_OBJECT_SCOPE_NOT_ENFORCED",
                        source.getPath(), sinkLine, methodName + "|" + idParameter,
                        "资源操作的主体、对象与租户范围核查",
                        "HIGH", strongAuthorization || accessCheck ? 0.75D : 0.92D,
                        "接口接收资源标识并调用业务操作；控制标记与实际资源范围的绑定需结合实现独立核查。",
                        "在解析最终资源后，使用当前登录主体执行项目、租户或所有者范围校验；"
                                + "不要仅依赖资源 ID 难以猜测或仅验证已登录。",
                        evidence));
                continue;
            }

            String controlledIdentity = resolveControlledIdentity(signature, body);
            if (StringUtils.hasText(controlledIdentity)) {
                AuthzLocation identityLocation = findControlledIdentityLine(
                        lines, signatureEnd, bodyEnd, controlledIdentity);
                int sinkLine = identityLocation.lineOr(i + 1);
                Map<String, Object> evidence = SecurityAgentCandidateSupport.evidence(
                        "client-controlled-identity", sinkLine);
                addLocationEvidence(evidence, i + 1, sinkLine, signatureEnd + 1,
                        bodyEnd + 1, methodName, mapping, authorization);
                evidence.put("identityParameter", controlledIdentity);
                evidence.put("authorizationObserved", strongAuthorization || accessCheck);
                addSinkEvidence(evidence, identityLocation);
                add(findings, SecurityAgentCandidateSupport.candidate(
                        context, module(), "AUTHZ_CLIENT_CONTROLLED_IDENTITY",
                        source.getPath(), sinkLine, methodName + "|" + controlledIdentity,
                        "客户端可控制业务身份或归属字段",
                        "HIGH", 0.90D,
                        "接口将客户端提供的用户、租户、所有者或角色标识直接用于赋值或业务操作，"
                                + "未观察到与当前登录主体的绑定校验。",
                        "从认证上下文派生用户和租户身份；若管理员确需代操作，使用显式权限并记录审计日志。",
                        evidence));
                continue;
            }

            if (stateChanging && !strongAuthorization && !accessCheck) {
                AuthzLocation mutationLocation = findMutationOperationLine(lines, signatureEnd, bodyEnd);
                int sinkLine = mutationLocation.lineOr(i + 1);
                Map<String, Object> evidence = SecurityAgentCandidateSupport.evidence(
                        "mutation-endpoint-without-authorization", sinkLine);
                addLocationEvidence(evidence, i + 1, sinkLine, signatureEnd + 1,
                        bodyEnd + 1, methodName, mapping, authorization);
                addSinkEvidence(evidence, mutationLocation);
                add(findings, SecurityAgentCandidateSupport.candidate(
                        context, module(), "AUTHZ_MISSING_MUTATION_GUARD",
                        source.getPath(), sinkLine, methodName,
                        "写操作接口缺少明确授权约束",
                        "HIGH", 0.87D,
                        "状态变更接口未观察到角色、权限或资源范围校验，已登录用户可能获得超出职责的操作能力。",
                        "为写接口配置最小权限，并在服务层对最终资源执行对象级授权，避免只依赖前端菜单控制。",
                        evidence));
            } else if (sensitiveEndpoint && !strongAuthorization && !accessCheck) {
                AuthzLocation readLocation = findReadOperationLine(lines, signatureEnd, bodyEnd);
                int sinkLine = readLocation.lineOr(i + 1);
                Map<String, Object> evidence = SecurityAgentCandidateSupport.evidence(
                        "sensitive-endpoint-without-authorization", sinkLine);
                addLocationEvidence(evidence, i + 1, sinkLine, signatureEnd + 1,
                        bodyEnd + 1, methodName, mapping, authorization);
                addSinkEvidence(evidence, readLocation);
                add(findings, SecurityAgentCandidateSupport.candidate(
                        context, module(), "AUTHZ_SENSITIVE_ENDPOINT_UNGUARDED",
                        source.getPath(), sinkLine, methodName,
                        "敏感查询接口缺少明确授权约束",
                        "MEDIUM", 0.81D,
                        "敏感数据或管理类查询接口未观察到细粒度权限约束，可能向普通登录用户暴露超范围信息。",
                        "根据数据分类配置读取权限，并将项目、租户和用户范围条件固化到服务层查询。",
                        evidence));
            }
        }
    }

    private String resolveClassAuthorization(List<String> lines) {
        for (int i = 0; i < lines.size(); i++) {
            String trimmed = lines.get(i).trim();
            if (trimmed.contains(" class ") || trimmed.startsWith("class ")
                    || trimmed.contains(" interface ")) {
                return join(lines, Math.max(0, i - 15), i);
            }
        }
        return "";
    }

    private int findMethodSignatureEnd(List<String> lines, int mappingLine) {
        int end = Math.min(lines.size() - 1, mappingLine + 15);
        for (int i = mappingLine; i <= end; i++) {
            String trimmed = lines.get(i).trim();
            if ((trimmed.contains("(") || i > mappingLine)
                    && (trimmed.contains("{") || trimmed.endsWith(";"))
                    && !trimmed.startsWith("@")) {
                return i;
            }
        }
        return -1;
    }

    private int findMethodBodyEnd(List<String> lines, int signatureEnd) {
        int max = Math.min(lines.size() - 1, signatureEnd + 140);
        int depth = 0;
        boolean started = false;
        for (int i = signatureEnd; i <= max; i++) {
            String line = stripStringsAndComments(lines.get(i));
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
        return max;
    }

    private boolean isMappingAnnotation(String line) {
        return line.contains("@GetMapping")
                || line.contains("@PostMapping")
                || line.contains("@PutMapping")
                || line.contains("@PatchMapping")
                || line.contains("@DeleteMapping")
                || line.contains("@RequestMapping");
    }

    private boolean isStateChangingMapping(String line) {
        String lower = line.toLowerCase(Locale.ROOT);
        return lower.contains("@postmapping")
                || lower.contains("@putmapping")
                || lower.contains("@patchmapping")
                || lower.contains("@deletemapping")
                || lower.contains("requestmethod.post")
                || lower.contains("requestmethod.put")
                || lower.contains("requestmethod.patch")
                || lower.contains("requestmethod.delete");
    }

    private String mappingType(String line) {
        if (line.contains("@PostMapping")) return "POST";
        if (line.contains("@PutMapping")) return "PUT";
        if (line.contains("@PatchMapping")) return "PATCH";
        if (line.contains("@DeleteMapping")) return "DELETE";
        if (line.contains("@GetMapping")) return "GET";
        return "REQUEST";
    }

    private String resolveMethodName(String signatureLine) {
        Matcher matcher = METHOD_NAME.matcher(signatureLine);
        String last = null;
        while (matcher.find()) {
            String candidate = matcher.group(1);
            if (!"if".equals(candidate) && !"for".equals(candidate)
                    && !"while".equals(candidate) && !"switch".equals(candidate)) {
                last = candidate;
            }
        }
        return last;
    }

    private String resolveIdParameter(String signature) {
        Matcher annotated = ID_PARAMETER.matcher(signature);
        if (annotated.find()) {
            return annotated.group(1);
        }
        Matcher explicit = EXPLICIT_ID_PARAMETER.matcher(signature);
        return explicit.find() ? explicit.group(1) : null;
    }

    private String resolveControlledIdentity(String signature, String body) {
        String[] names = {"userId", "tenantId", "ownerId", "accountId", "roleId"};
        for (String name : names) {
            if (!containsIgnoreCase(signature, name)) {
                continue;
            }
            String compact = body.replaceAll("\\s+", "");
            if (containsIgnoreCase(compact, "set" + capitalize(name) + "(" + name + ")")
                    || containsIgnoreCase(compact, "assign" + capitalize(name) + "(")
                    || containsIgnoreCase(compact, "update" + capitalize(name) + "(")) {
                return name;
            }
        }
        return null;
    }

    private AuthzLocation findResourceOperationLine(List<String> lines,
                                                    int start,
                                                    int end,
                                                    String idParameter) {
        if (!StringUtils.hasText(idParameter)) {
            return AuthzLocation.none();
        }
        return firstMatchingLine(lines, start, end, idParameter, RESOURCE_OPERATION_MARKERS);
    }

    private AuthzLocation findMutationOperationLine(List<String> lines, int start, int end) {
        return firstMatchingLine(lines, start, end, null, MUTATION_OPERATION_MARKERS);
    }

    private AuthzLocation findReadOperationLine(List<String> lines, int start, int end) {
        return firstMatchingLine(lines, start, end, null, READ_OPERATION_MARKERS);
    }

    private AuthzLocation findControlledIdentityLine(List<String> lines,
                                                     int start,
                                                     int end,
                                                     String identityParameter) {
        if (!StringUtils.hasText(identityParameter)) {
            return AuthzLocation.none();
        }
        String identity = identityParameter.toLowerCase(Locale.ROOT);
        String capitalized = capitalize(identityParameter).toLowerCase(Locale.ROOT);
        for (int i = Math.max(0, start); i <= end && i < lines.size(); i++) {
            String compact = compactCode(lines.get(i));
            if (!compact.contains(identity)) {
                continue;
            }
            if (compact.contains("set" + capitalized + "(" + identity + ")")
                    || compact.contains("assign" + capitalized + "(")
                    || compact.contains("update" + capitalized + "(")
                    || compact.contains("." + identity + "=" + identity)) {
                return AuthzLocation.of(i + 1, "client-controlled-" + identityParameter);
            }
        }
        return AuthzLocation.none();
    }

    private AuthzLocation firstMatchingLine(List<String> lines,
                                            int start,
                                            int end,
                                            String requiredToken,
                                            String[] markers) {
        String required = StringUtils.hasText(requiredToken)
                ? requiredToken.toLowerCase(Locale.ROOT) : null;
        for (int i = Math.max(0, start); i <= end && i < lines.size(); i++) {
            String compact = compactCode(lines.get(i));
            if (required != null && !compact.contains(required)) {
                continue;
            }
            String marker = firstMarker(compact, markers);
            if (marker != null) {
                return AuthzLocation.of(i + 1, normalizeMarker(marker));
            }
        }
        return AuthzLocation.none();
    }

    private String firstMarker(String compact, String[] markers) {
        if (compact == null || markers == null) {
            return null;
        }
        for (String marker : markers) {
            if (compact.contains(marker)) {
                return marker;
            }
        }
        return null;
    }

    private String compactCode(String line) {
        return stripStringsAndComments(line)
                .replaceAll("\\s+", "")
                .toLowerCase(Locale.ROOT);
    }

    private String normalizeMarker(String marker) {
        if (marker == null) {
            return null;
        }
        return marker.replace("(", "")
                .replace(".", "")
                .replace("service", "service.");
    }

    private void addLocationEvidence(Map<String, Object> evidence,
                                     int entryLine,
                                     int sinkLine,
                                     int methodSignatureLine,
                                     int bodyEndLine,
                                     String methodName,
                                     String mapping,
                                     String authorization) {
        evidence.put("entryLine", entryLine);
        evidence.put("sinkLine", sinkLine);
        evidence.put("methodSignatureLine", methodSignatureLine);
        evidence.put("bodyStartLine", methodSignatureLine);
        evidence.put("bodyEndLine", bodyEndLine);
        evidence.put("method", methodName);
        evidence.put("mapping", mapping);
        evidence.put("authorizationGuard", hasAuthenticatedOnly(authorization)
                ? "authenticated-only" : "not-observed");
        evidence.put("limitations", CONTROLLER_LOCAL_LIMITATIONS);
    }

    private void addSinkEvidence(Map<String, Object> evidence, AuthzLocation location) {
        if (location == null || !location.isPresent()) {
            return;
        }
        evidence.put("detectedSink", location.getOperation());
    }

    private boolean bodyReferencesResource(String body, String idParameter) {
        if (!containsIgnoreCase(body, idParameter)) {
            return false;
        }
        String lower = body.toLowerCase(Locale.ROOT);
        return lower.contains("findbyid(")
                || lower.contains("deletebyid(")
                || lower.contains("getbyid(")
                || lower.contains("loadbyid(")
                || lower.contains("findbyprojectid(")
                || lower.contains("findbyuserid(")
                || lower.contains("updatebyid(")
                || lower.contains("service.delete(")
                || lower.contains("service.update(");
    }

    private boolean hasStrongAuthorization(String text) {
        String lower = text.toLowerCase(Locale.ROOT);
        return lower.contains("hasrole(")
                || lower.contains("hasanyrole(")
                || lower.contains("hasauthority(")
                || lower.contains("hasanyauthority(")
                || lower.contains("haspermission(")
                || lower.contains("@secured")
                || lower.contains("@rolesallowed")
                || lower.contains("@requirespermissions")
                || lower.contains("@requiresroles");
    }

    private boolean hasAuthenticatedOnly(String text) {
        return text.toLowerCase(Locale.ROOT).contains("isauthenticated()");
    }

    private boolean hasResourceAccessCheck(String body) {
        String lower = body.toLowerCase(Locale.ROOT);
        return lower.contains("haspermission(")
                || lower.contains("checkpermission(")
                || lower.contains("authorize(")
                || lower.contains("authorizationservice")
                || lower.contains("accesscontrol")
                || lower.contains("assertowner")
                || lower.contains("checkowner")
                || lower.contains("currenttenant")
                || lower.contains("tenantcontext")
                || lower.contains("getprincipal(")
                || lower.contains("authentication.getname(")
                || lower.contains("securitycontextholder");
    }

    private boolean isSensitiveEndpoint(String signature, String methodName) {
        String lower = (signature + " " + methodName).toLowerCase(Locale.ROOT);
        String[] terms = {
                "admin", "permission", "role", "credential", "secret", "token",
                "password", "config", "system", "user", "project", "audit", "finding"
        };
        for (String term : terms) {
            if (lower.contains(term)) {
                return true;
            }
        }
        return false;
    }

    private String join(List<String> lines, int start, int end) {
        StringBuilder builder = new StringBuilder();
        for (int i = Math.max(0, start); i <= end && i < lines.size(); i++) {
            builder.append(lines.get(i)).append('\n');
        }
        return builder.toString();
    }

    private String stripStringsAndComments(String line) {
        if (line == null) {
            return "";
        }
        return line.replaceAll("\"(?:\\\\.|[^\"\\\\])*\"", "\"\"")
                .replaceAll("'(?:\\\\.|[^'\\\\])*'", "''")
                .replaceAll("//.*$", "");
    }

    private boolean containsIgnoreCase(String value, String search) {
        return value != null && search != null
                && value.toLowerCase(Locale.ROOT).contains(search.toLowerCase(Locale.ROOT));
    }

    private String capitalize(String value) {
        if (!StringUtils.hasText(value)) {
            return "";
        }
        return Character.toUpperCase(value.charAt(0)) + value.substring(1);
    }

    private void add(Map<String, SecurityAgentCandidate> findings,
                     SecurityAgentCandidate candidate) {
        if (candidate != null && !findings.containsKey(candidate.getFingerprint())) {
            findings.put(candidate.getFingerprint(), candidate);
        }
    }

    private static final class AuthzLocation {
        private final int lineNumber;
        private final String operation;

        private AuthzLocation(int lineNumber, String operation) {
            this.lineNumber = lineNumber;
            this.operation = operation;
        }

        static AuthzLocation of(int lineNumber, String operation) {
            return new AuthzLocation(lineNumber, operation);
        }

        static AuthzLocation none() {
            return new AuthzLocation(0, null);
        }

        boolean isPresent() {
            return lineNumber > 0;
        }

        int lineOr(int fallback) {
            return isPresent() ? lineNumber : fallback;
        }

        String getOperation() {
            return operation;
        }
    }
}
