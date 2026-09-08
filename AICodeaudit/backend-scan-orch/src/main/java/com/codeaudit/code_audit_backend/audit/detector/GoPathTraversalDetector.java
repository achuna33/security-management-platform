package com.codeaudit.code_audit_backend.audit.detector;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * High-confidence Go path traversal detector for common file read and file serving APIs.
 */
public class GoPathTraversalDetector implements SecurityIssueDetector {

    private static final String TYPE = "PATH_TRAVERSAL";
    private static final String SEVERITY = "high";
    private static final String DESCRIPTION = "可能的Go路径遍历漏洞：HTTP输入进入文件读取或文件服务API。";
    private static final String RECOMMENDATION = "将用户输入限制为文件名或白名单标识；使用filepath.Base/Clean后校验路径仍位于允许根目录内。";
    private static final String SLINK = "go-path-traversal";

    private static final Pattern FILE_SINK_PATTERN = Pattern.compile(
            "\\b(?:os\\.(?:ReadFile|Open|OpenFile|Stat|Lstat)|ioutil\\.ReadFile)\\s*\\("
    );
    private static final Pattern SERVE_FILE_PATTERN = Pattern.compile(
            "\\bhttp\\.ServeFile\\s*\\("
    );

    @Override
    public List<VulnerabilityDTO> detect(String code, String language, String filePath) {
        List<VulnerabilityDTO> vulnerabilities = new ArrayList<VulnerabilityDTO>();
        if (!GoDetectorSupport.isGo(language, filePath) || code == null || code.trim().isEmpty()) {
            return vulnerabilities;
        }

        String[] lines = code.split("\\r?\\n", -1);
        Set<String> taintedVariables = GoDetectorSupport.collectTaintedVariables(
                lines,
                new GoDetectorSupport.ExpressionSkipper() {
                    @Override
                    public boolean shouldSkip(String expression) {
                        return isSanitizedPathExpression(expression);
                    }
                });
        Set<String> fingerprints = new HashSet<String>();
        String currentMethod = "";

        for (int i = 0; i < lines.length; i++) {
            String line = GoDetectorSupport.stripLineComment(lines[i]);
            String functionName = GoDetectorSupport.functionName(line);
            if (functionName != null) {
                currentMethod = functionName;
            }
            if (unsafeSinkArgument(line, taintedVariables) != null) {
                addFinding(vulnerabilities, fingerprints, filePath, i + 1, currentMethod,
                        "HTTP输入进入Go文件路径参数");
            }
        }

        return vulnerabilities;
    }

    private String unsafeSinkArgument(String line, Set<String> taintedVariables) {
        if (FILE_SINK_PATTERN.matcher(line).find()) {
            List<String> args = GoDetectorSupport.sinkArguments(line, FILE_SINK_PATTERN);
            if (!args.isEmpty() && isTaintedPathExpression(args.get(0), taintedVariables)) {
                return args.get(0);
            }
        }
        if (SERVE_FILE_PATTERN.matcher(line).find()) {
            List<String> args = GoDetectorSupport.sinkArguments(line, SERVE_FILE_PATTERN);
            if (args.size() >= 3 && isTaintedPathExpression(args.get(2), taintedVariables)) {
                return args.get(2);
            }
        }
        return null;
    }

    private boolean isTaintedPathExpression(String expression, Set<String> taintedVariables) {
        return GoDetectorSupport.isTaintedExpression(
                expression,
                taintedVariables,
                new GoDetectorSupport.ExpressionSkipper() {
                    @Override
                    public boolean shouldSkip(String expression) {
                        return isSanitizedPathExpression(expression);
                    }
                });
    }

    private boolean isSanitizedPathExpression(String expression) {
        String lower = expression != null ? expression.toLowerCase(Locale.ROOT) : "";
        return lower.contains("filepath.base(")
                || lower.contains("path.base(")
                || lower.contains("safefilepath(")
                || lower.contains("validfilepath(")
                || lower.contains("allowedfilepath(");
    }

    private void addFinding(List<VulnerabilityDTO> vulnerabilities,
                            Set<String> fingerprints,
                            String filePath,
                            int lineNumber,
                            String methodName,
                            String reason) {
        String fingerprint = (filePath != null ? filePath : "") + "|" + lineNumber + "|" + reason;
        if (fingerprints.add(fingerprint)) {
            vulnerabilities.add(GoDetectorSupport.finding(
                    TYPE,
                    SEVERITY,
                    DESCRIPTION + " " + reason,
                    RECOMMENDATION,
                    SLINK,
                    filePath,
                    lineNumber,
                    methodName));
        }
    }
}
