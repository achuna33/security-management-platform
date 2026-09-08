package com.codeaudit.code_audit_backend.audit.codeql;

import com.alibaba.fastjson2.JSON;
import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * SARIF findings -> VulnerabilityDTO（复用漏洞表结构）。
 *
 * MVP 目标：生成兼容 AIAuditController#hit-defects 的 callGraph，并设置 hit=true。
 */
@Component
@Slf4j
@RequiredArgsConstructor
public class CodeQlFindingMapper {

    private static final Map<String, Long> GROUP_KEY_BY_TYPE;
    static {
        Map<String, Long> m = new HashMap<>();
        m.put("injection", 1L);
        m.put("xss", 2L);
        m.put("csrf", 3L);
        m.put("auth", 4L);
        m.put("file_upload", 5L);
        m.put("ARBITRARY_FILE_UPLOAD", 5L);
        m.put("ARBITRARY_FILE_WRITE", 5L);
        m.put("PATH_TRAVERSAL", 5L);
        m.put("command_injection", 6L);
        m.put("other", 7L);
        GROUP_KEY_BY_TYPE = Collections.unmodifiableMap(m);
    }

    private final DefaultCodeParser codeParser = new DefaultCodeParser();
    private static final Pattern GO_FUNC_PATTERN = Pattern.compile(
            "^\\s*func\\s+(?:\\([^)]*\\)\\s*)?([A-Za-z_][A-Za-z0-9_]*)\\s*\\(");

    public long getGroupKey(String type) {
        if (type == null) return GROUP_KEY_BY_TYPE.getOrDefault("other", 7L);
        return GROUP_KEY_BY_TYPE.getOrDefault(type, GROUP_KEY_BY_TYPE.getOrDefault("other", 7L));
    }

    public List<VulnerabilityDTO> mapFindings(List<CodeQlFinding> findings,
                                                long projectId,
                                                Path srcDir) {
        return mapFindings(findings, projectId, srcDir, "java");
    }

    public List<VulnerabilityDTO> mapFindings(List<CodeQlFinding> findings,
                                                long projectId,
                                                Path srcDir,
                                                String language) {
        if (findings == null || findings.isEmpty()) return Collections.emptyList();
        Objects.requireNonNull(srcDir, "srcDir");

        List<VulnerabilityDTO> out = new ArrayList<>();
        for (CodeQlFinding finding : findings) {
            if (finding == null) continue;
            if (finding.getStartLine() == null) continue;

            CodeQlTypeAndSeverity mapping = mapTypeSeverity(finding);
            String type = mapping.typeName;
            String severity = mapping.severity;

            // 解析源码，定位包含 startLine 的 methodInfo，用于生成 method id + callGraph
            CodeLocationAndMethod loc = resolveLocationAndMethod(srcDir, finding.getFileUri(), finding.getStartLine(), language);
            if (loc == null) {
                // MVP：找不到方法就兜底创建漏洞（AI 不一定会触发，但至少前端可见）
                VulnerabilityDTO dto = buildFallbackVulnerability(projectId, type, severity, finding, srcDir);
                dto.setHit(true);
                out.add(dto);
                continue;
            }

            VulnerabilityDTO dto = new VulnerabilityDTO();
            dto.setProjectId(projectId);
            dto.setFile(loc.className);
            dto.setLine(String.valueOf(finding.getStartLine()));
            dto.setMethodName(loc.methodName);
            dto.setType(type);
            dto.setSeverity(severity);
            dto.setDescription(finding.getMessage() != null ? finding.getMessage() : "");
            dto.setRecommendation(mapping.recommendationName != null ? mapping.recommendationName : type);
            dto.setSlink(finding.getRuleId());
            dto.setStatus("open");
            dto.setDetectedTime(LocalDateTime.now());
            dto.setHit(true);

            dto.setCallGraph(buildCallGraph(loc.className, loc.methodName, loc.methodId, finding.getStartLine()));

            out.add(dto);
        }

        return out;
    }

    private VulnerabilityDTO buildFallbackVulnerability(long projectId,
                                                        String type,
                                                        String severity,
                                                        CodeQlFinding finding,
                                                        Path srcDir) {
        VulnerabilityDTO dto = new VulnerabilityDTO();
        dto.setProjectId(projectId);
        dto.setType(type);
        dto.setSeverity(severity);
        dto.setDescription(finding.getMessage() != null ? finding.getMessage() : "");
        dto.setRecommendation(type);
        dto.setSlink(finding.getRuleId());
        dto.setStatus("open");
        dto.setDetectedTime(LocalDateTime.now());
        dto.setHit(true);
        // 找不到精确 method 的情况下：最小保证字段非空
        String file = displayPathOrUnknown(srcDir, finding.getFileUri());
        dto.setFile(file);
        dto.setMethodName("unknown");
        dto.setLine(String.valueOf(finding.getStartLine() != null ? finding.getStartLine() : 0));

        // callGraph 无法保证 AI 能解析，但不影响前端展示
        int lineVal = finding.getStartLine() != null ? finding.getStartLine() : 0;
        String methodId = file + ".unknown()";
        dto.setCallGraph(buildCallGraph(file, "unknown", methodId, lineVal));
        return dto;
    }

    private static class CodeQlTypeAndSeverity {
        private final String typeName;
        private final String severity;
        private final String recommendationName;

        private CodeQlTypeAndSeverity(String typeName, String severity, String recommendationName) {
            this.typeName = typeName;
            this.severity = severity;
            this.recommendationName = recommendationName;
        }
    }

    private CodeQlTypeAndSeverity mapTypeSeverity(CodeQlFinding finding) {
        String ruleId = safeLower(finding.getRuleId());
        String msg = safeLower(finding.getMessage());
        String level = safeLower(finding.getLevel());

        String severity;
        switch (level) {
            case "error":
                severity = "CRITICAL";
                break;
            case "warning":
                severity = "HIGH";
                break;
            case "note":
                severity = "MEDIUM";
                break;
            default:
                severity = "LOW";
                break;
        }

        if (contains(ruleId, "xss") || contains(msg, "xss")) {
            return new CodeQlTypeAndSeverity("xss", severity, "XSS检测（CodeQL）");
        }
        if (contains(ruleId, "csrf") || contains(msg, "csrf")) {
            return new CodeQlTypeAndSeverity("csrf", severity, "CSRF检测（CodeQL）");
        }
        if (contains(ruleId, "command") || contains(ruleId, "exec") || contains(msg, "command")) {
            return new CodeQlTypeAndSeverity("command_injection", severity, "命令注入检测（CodeQL）");
        }
        if (isFileUploadFinding(ruleId, msg)) {
            return new CodeQlTypeAndSeverity("file_upload", severity, "文件上传检测（CodeQL）");
        }
        if (isFileWriteFinding(ruleId, msg)) {
            return new CodeQlTypeAndSeverity("ARBITRARY_FILE_WRITE", severity, "任意文件写入检测（CodeQL）");
        }
        if (isPathTraversalFinding(ruleId, msg)) {
            return new CodeQlTypeAndSeverity("PATH_TRAVERSAL", severity, "路径遍历检测（CodeQL）");
        }
        if (contains(ruleId, "auth") || contains(ruleId, "authorization") || contains(msg, "auth") || contains(msg, "authorization")) {
            return new CodeQlTypeAndSeverity("auth", severity, "认证/授权检测（CodeQL）");
        }
        if (contains(ruleId, "sql") || contains(ruleId, "injection") || contains(msg, "sql") || contains(msg, "injection")) {
            return new CodeQlTypeAndSeverity("injection", severity, "注入漏洞检测（CodeQL）");
        }

        return new CodeQlTypeAndSeverity("other", severity, "其他漏洞检测（CodeQL）");
    }

    private static boolean isFileUploadFinding(String ruleId, String msg) {
        return contains(ruleId, "upload")
                || contains(msg, "upload")
                || contains(ruleId, "transferto")
                || contains(msg, "transferto");
    }

    private static boolean isFileWriteFinding(String ruleId, String msg) {
        return contains(ruleId, "arbitrary-file-write")
                || contains(ruleId, "file-write")
                || contains(ruleId, "filewrite")
                || contains(msg, "arbitrary file write")
                || contains(msg, "file write")
                || contains(ruleId, "fileoutputstream")
                || contains(msg, "fileoutputstream");
    }

    private static boolean isPathTraversalFinding(String ruleId, String msg) {
        return (contains(ruleId, "path") && contains(ruleId, "travers"))
                || (contains(msg, "path") && contains(msg, "travers"))
                || (contains(ruleId, "zip") && contains(ruleId, "slip"))
                || contains(msg, "zip slip");
    }

    private static boolean contains(String s, String sub) {
        return s != null && sub != null && s.contains(sub);
    }

    private static String safeLower(String s) {
        return s == null ? "" : s.toLowerCase();
    }

    private static class CodeLocationAndMethod {
        private final String className;
        private final String methodName;
        private final String methodId;

        private CodeLocationAndMethod(String className, String methodName, String methodId) {
            this.className = className;
            this.methodName = methodName;
            this.methodId = methodId;
        }
    }

    /**
     * 找到包含 line 的 methodInfo 并返回 className/methodName。
     */
    private CodeLocationAndMethod resolveLocationAndMethod(Path srcDir, String fileUri, int line, String language) {
        try {
            SourceLocation sourceLocation = resolveSourceLocation(srcDir, fileUri);
            if (sourceLocation == null || sourceLocation.path == null) return null;
            if (isGoLanguage(language, sourceLocation.displayPath)) {
                return resolveGoLocationAndMethod(sourceLocation.path, sourceLocation.displayPath, line);
            }

            String fullCode = new String(Files.readAllBytes(sourceLocation.path), StandardCharsets.UTF_8);
            CodeParser.ParseResult parseResult = codeParser.parseSourceCode(fullCode);
            if (parseResult == null || parseResult.getMethods() == null) return null;

            // 优先：包含该行的方法
            CodeParser.MethodInfo chosen = null;
            for (CodeParser.MethodInfo m : parseResult.getMethods()) {
                if (m == null) continue;
                int start = m.getStartLine();
                int end = m.getEndLine();
                if (start <= line && line <= end) {
                    chosen = m;
                    break;
                }
            }
            // 兜底：取最近的 startLine 方法
            if (chosen == null) {
                int bestDelta = Integer.MAX_VALUE;
                for (CodeParser.MethodInfo m : parseResult.getMethods()) {
                    if (m == null) continue;
                    int delta = Math.abs(m.getStartLine() - line);
                    if (delta < bestDelta) {
                        bestDelta = delta;
                        chosen = m;
                    }
                }
            }
            if (chosen == null) return null;

            String className = parseResult.getClassName();
            String methodName = chosen.getName();
            String methodId = generateMethodId(className, chosen.getName(), chosen.getSignature());

            return new CodeLocationAndMethod(className, methodName, methodId);
        } catch (Exception e) {
            log.debug("resolveLocationAndMethod failed: uri={}, line={}, err={}", fileUri, line, e.getMessage());
            return null;
        }
    }

    /**
     * 从 extracted srcDir 中定位 SARIF 的 fileUri 对应源文件。
     */
    private Path resolveSourceFile(Path srcDir, String fileUri) {
        SourceLocation location = resolveSourceLocation(srcDir, fileUri);
        return location != null ? location.path : null;
    }

    private SourceLocation resolveSourceLocation(Path srcDir, String fileUri) {
        if (fileUri == null) return null;
        String normalized = normalizeUriToRelativePath(fileUri);
        if (normalized == null || normalized.trim().isEmpty()) return null;

        Path direct = srcDir.resolve(normalized).normalize();
        if (Files.exists(direct) && Files.isRegularFile(direct)) {
            return new SourceLocation(direct, relativeDisplayPath(srcDir, direct, normalized));
        }

        // fallback: 遍历查找 endsWith
        String suffix = normalized.startsWith("/") ? normalized.substring(1) : normalized;
        try (Stream<Path> s = Files.walk(srcDir)) {
            Optional<Path> found = s
                    .filter(Files::isRegularFile)
                    .filter(p -> p.toString().replace('\\', '/').endsWith(suffix))
                    .findFirst();
            if (found.isPresent()) {
                return new SourceLocation(found.get(), relativeDisplayPath(srcDir, found.get(), normalized));
            }
        } catch (IOException e) {
            log.debug("resolveSourceLocation suffix walk failed: uri={}, err={}", fileUri, e.getMessage());
        }

        String fileName = normalized;
        int slash = fileName.lastIndexOf('/');
        if (slash >= 0) {
            fileName = fileName.substring(slash + 1);
        }
        final String candidateFileName = fileName;
        if (!candidateFileName.isEmpty()) {
            try (Stream<Path> s = Files.walk(srcDir)) {
                Optional<Path> found = s
                        .filter(Files::isRegularFile)
                        .filter(p -> p.getFileName() != null && candidateFileName.equals(p.getFileName().toString()))
                        .findFirst();
                if (found.isPresent()) {
                    return new SourceLocation(found.get(), relativeDisplayPath(srcDir, found.get(), normalized));
                }
            } catch (IOException e) {
                log.debug("resolveSourceLocation filename walk failed: uri={}, err={}", fileUri, e.getMessage());
            }
        }
        return null;
    }

    private String normalizeUriToRelativePath(String fileUri) {
        String uri = fileUri;
        uri = uri.replace('\\', '/');
        if (uri.startsWith("file://")) {
            uri = uri.substring("file://".length());
        }
        while (uri.startsWith("/")) uri = uri.substring(1);

        // 常见：src/main/java/.../Foo.java
        String marker = "src/main/java/";
        int idx = uri.indexOf(marker);
        if (idx >= 0) {
            return uri.substring(idx + marker.length());
        }
        // 兼容：BOOT-INF/classes/.../Foo.java（少见，但做兜底）
        marker = "BOOT-INF/classes/";
        idx = uri.indexOf(marker);
        if (idx >= 0) {
            return uri.substring(idx + marker.length());
        }

        // 兜底：直接把尾部作为相对路径
        if (uri.contains("/")) return uri;
        return null;
    }

    private CodeLocationAndMethod resolveGoLocationAndMethod(Path srcFile, String displayPath, int line) throws IOException {
        List<String> lines = Files.readAllLines(srcFile, StandardCharsets.UTF_8);
        GoFunction chosen = null;
        for (int i = 0; i < lines.size(); i++) {
            Matcher matcher = GO_FUNC_PATTERN.matcher(lines.get(i));
            if (!matcher.find()) {
                continue;
            }
            int startLine = i + 1;
            int endLine = findGoFunctionEndLine(lines, i);
            GoFunction function = new GoFunction(matcher.group(1), startLine, endLine);
            if (startLine <= line && line <= endLine) {
                chosen = function;
                break;
            }
            if (chosen == null || Math.abs(startLine - line) < Math.abs(chosen.startLine - line)) {
                chosen = function;
            }
        }
        if (chosen == null) {
            return null;
        }
        String file = displayPath != null && !displayPath.trim().isEmpty()
                ? displayPath
                : srcFile.getFileName().toString();
        String methodId = file + "." + chosen.name + "()";
        return new CodeLocationAndMethod(file, chosen.name, methodId);
    }

    private int findGoFunctionEndLine(List<String> lines, int functionLineIndex) {
        int depth = 0;
        boolean seenOpeningBrace = false;
        for (int i = functionLineIndex; i < lines.size(); i++) {
            String line = stripGoLineComment(lines.get(i));
            for (int j = 0; j < line.length(); j++) {
                char c = line.charAt(j);
                if (c == '{') {
                    depth++;
                    seenOpeningBrace = true;
                } else if (c == '}') {
                    depth--;
                    if (seenOpeningBrace && depth <= 0) {
                        return i + 1;
                    }
                }
            }
        }
        return lines.size();
    }

    private String stripGoLineComment(String line) {
        if (line == null) {
            return "";
        }
        boolean inDouble = false;
        boolean inBacktick = false;
        for (int i = 0; i + 1 < line.length(); i++) {
            char c = line.charAt(i);
            char prev = i > 0 ? line.charAt(i - 1) : '\0';
            if (c == '"' && !inBacktick && prev != '\\') {
                inDouble = !inDouble;
            } else if (c == '`' && !inDouble) {
                inBacktick = !inBacktick;
            }
            if (!inDouble && !inBacktick && c == '/' && line.charAt(i + 1) == '/') {
                return line.substring(0, i);
            }
        }
        return line;
    }

    private String displayPathOrUnknown(Path srcDir, String fileUri) {
        SourceLocation location = resolveSourceLocation(srcDir, fileUri);
        if (location != null && location.displayPath != null && !location.displayPath.trim().isEmpty()) {
            return location.displayPath;
        }
        String normalized = normalizeUriToRelativePath(fileUri);
        if (normalized != null && !normalized.trim().isEmpty()) {
            String fileName = normalized;
            int slash = fileName.lastIndexOf('/');
            if (slash >= 0 && slash + 1 < fileName.length()) {
                fileName = fileName.substring(slash + 1);
            }
            if (!fileName.trim().isEmpty()) {
                return fileName;
            }
        }
        return "UnknownClass";
    }

    private String relativeDisplayPath(Path srcDir, Path srcFile, String fallback) {
        try {
            Path normalizedRoot = srcDir.toAbsolutePath().normalize();
            Path normalizedFile = srcFile.toAbsolutePath().normalize();
            if (normalizedFile.startsWith(normalizedRoot)) {
                String relative = normalizedRoot.relativize(normalizedFile).toString().replace('\\', '/');
                if (!relative.trim().isEmpty()) {
                    return relative;
                }
            }
        } catch (Exception ignored) {
            // Use fallback below.
        }
        return fallback != null ? fallback.replace('\\', '/') : "";
    }

    private boolean isGoLanguage(String language, String displayPath) {
        String normalized = language == null ? "" : language.trim().toLowerCase();
        return "go".equals(normalized) || "golang".equals(normalized)
                || (displayPath != null && displayPath.toLowerCase().endsWith(".go"));
    }

    private static class SourceLocation {
        private final Path path;
        private final String displayPath;

        private SourceLocation(Path path, String displayPath) {
            this.path = path;
            this.displayPath = displayPath;
        }
    }

    private static class GoFunction {
        private final String name;
        private final int startLine;
        private final int endLine;

        private GoFunction(String name, int startLine, int endLine) {
            this.name = name;
            this.startLine = startLine;
            this.endLine = endLine;
        }
    }

    private String buildCallGraph(String className, String methodName, String methodId, int line) {
        // AIAuditController 依赖：
        //  - callGraph.relationship 拆分出 nodeKey
        //  - callGraphMap.get(nodeKey).properties.id 存方法签名（MethodSignatureId）
        //  - code读取按 sign 的 className 来找类文件

        Map<String, Object> callGraph = new HashMap<>();
        callGraph.put("relationship", "x->z");

        Map<String, Object> xNode = new HashMap<>();
        xNode.put("name", methodName);
        Map<String, String> xProps = new HashMap<>();
        xProps.put("id", methodId);
        xProps.put("className", className);
        xProps.put("name", methodName);
        xProps.put("line", String.valueOf(line));
        xNode.put("properties", xProps);

        Map<String, Object> zNode = new HashMap<>();
        zNode.put("name", methodName);
        Map<String, String> zProps = new HashMap<>();
        zProps.put("id", methodId);
        zProps.put("className", className);
        zProps.put("name", methodName);
        zProps.put("line", String.valueOf(line));
        zNode.put("properties", zProps);

        callGraph.put("x", xNode);
        callGraph.put("z", zNode);

        return JSON.toJSONString(callGraph);
    }

    private String generateMethodId(String className, String methodName, String signature) {
        if (className == null || className.trim().isEmpty() || methodName == null || signature == null || signature.trim().isEmpty()) {
            return className + "." + methodName + "()";
        }
        List<String> paramTypes = parseParameterTypesFromSignature(signature);
        String returnType = parseReturnTypeFromSignature(signature);
        return generateJNISignature(className, methodName, paramTypes, returnType);
    }

    // 以下解析逻辑与 AIAuditController 保持一致（确保 properties.id 与 AI 侧比较规则匹配）
    private List<String> parseParameterTypesFromSignature(String signature) {
        List<String> paramTypes = new ArrayList<>();
        int start = signature.indexOf('(');
        int end = signature.lastIndexOf(')');
        if (start != -1 && end != -1 && start < end) {
            String paramsPart = signature.substring(start + 1, end).trim();
            if (!paramsPart.isEmpty()) {
                // 泛型感知分割：只在尖括号深度为0时按逗号分割，避免 Map<K,V> 被错误拆分
                for (String segment : splitParamsAwareOfGenerics(paramsPart)) {
                    String param = segment.trim();
                    int spaceIndex = param.indexOf(' ');
                    if (spaceIndex != -1) {
                        paramTypes.add(param.substring(0, spaceIndex).trim());
                    }
                }
            }
        }
        return paramTypes;
    }

    /**
     * 按逗号分割参数列表，忽略尖括号内的逗号（用于处理泛型类型如 Map&lt;String, Integer&gt;）。
     */
    private static List<String> splitParamsAwareOfGenerics(String paramsPart) {
        List<String> result = new ArrayList<>();
        int depth = 0;
        StringBuilder current = new StringBuilder();
        for (int i = 0; i < paramsPart.length(); i++) {
            char c = paramsPart.charAt(i);
            if (c == '<') {
                depth++;
                current.append(c);
            } else if (c == '>') {
                depth--;
                current.append(c);
            } else if (c == ',' && depth == 0) {
                String segment = current.toString().trim();
                if (!segment.isEmpty()) {
                    result.add(segment);
                }
                current = new StringBuilder();
            } else {
                current.append(c);
            }
        }
        String last = current.toString().trim();
        if (!last.isEmpty()) {
            result.add(last);
        }
        return result;
    }

    private String parseReturnTypeFromSignature(String signature) {
        int end = signature.indexOf('(');
        if (end != -1) {
            String returnPart = signature.substring(0, end).trim();
            int spaceIndex = returnPart.lastIndexOf(' ');
            if (spaceIndex != -1) {
                return returnPart.substring(0, spaceIndex).trim();
            }
        }
        return "void";
    }

    private String generateJNISignature(String className, String methodName, List<String> paramTypes, String returnType) {
        String jniClassName = className;
        // returnType 在当前 AI 侧生成方法签名时仅用于兼容变量，不参与拼接结果
        convertTypeToJNI(returnType);
        StringBuilder jniParams = new StringBuilder();
        for (String paramType : paramTypes) {
            jniParams.append(convertTypeToJNI(paramType));
        }
        return jniClassName + "." + methodName + "(" + jniParams + ")";
    }

    private String convertTypeToJNI(String type) {
        if (type == null) return "Ljava/lang/Object;";
        switch (type) {
            case "void":
                return "V";
            case "boolean":
                return "Z";
            case "byte":
                return "B";
            case "char":
                return "C";
            case "short":
                return "S";
            case "int":
                return "I";
            case "long":
                return "J";
            case "float":
                return "F";
            case "double":
                return "D";
            default:
                if (type.contains(".")) {
                    return "L" + type.replace('.', '/') + ";";
                } else {
                    return "L" + type + ";";
                }
        }
    }
}
