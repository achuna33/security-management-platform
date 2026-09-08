package com.codeaudit.code_audit_backend.audit.detector;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * High-confidence Go SSRF detector for net/http client APIs.
 */
public class GoSsrfDetector implements SecurityIssueDetector {

    private static final String TYPE = "SSRF";
    private static final String SEVERITY = "high";
    private static final String DESCRIPTION = "可能的Go SSRF漏洞：HTTP输入进入服务端出站请求URL。";
    private static final String RECOMMENDATION = "不要直接请求用户输入的URL；使用域名/IP白名单，禁止内网、环回、云元数据地址，并在解析和重定向后再次校验目标。";
    private static final String SLINK = "go-ssrf";

    private static final Pattern REQUEST_ASSIGNMENT_PATTERN = Pattern.compile(
            "(?:^|[;{])\\s*(?:var\\s+)?([A-Za-z_][A-Za-z0-9_]*)\\s*(?::=|=)\\s*http\\.NewRequest(?:WithContext)?\\s*\\("
    );
    private static final Pattern DIRECT_SINK_PATTERN = Pattern.compile(
            "\\bhttp\\.(?:Get|Post|PostForm|Head)\\s*\\("
    );
    private static final Pattern NEW_REQUEST_PATTERN = Pattern.compile(
            "\\bhttp\\.NewRequest(?:WithContext)?\\s*\\("
    );
    private static final Pattern DO_PATTERN = Pattern.compile(
            "\\.(?:Do)\\s*\\("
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
                        return isValidatedUrlExpression(expression);
                    }
                });
        Map<String, RequestAssignment> taintedRequests = new HashMap<String, RequestAssignment>();
        Set<String> fingerprints = new HashSet<String>();
        String currentMethod = "";

        for (int i = 0; i < lines.length; i++) {
            String line = GoDetectorSupport.stripLineComment(lines[i]);
            String functionName = GoDetectorSupport.functionName(line);
            if (functionName != null) {
                currentMethod = functionName;
            }

            RequestAssignment requestAssignment = parseTaintedRequestAssignment(line, taintedVariables, i + 1, currentMethod);
            if (requestAssignment != null) {
                taintedRequests.put(requestAssignment.variableName, requestAssignment);
            }

            if (isDirectUnsafeRequest(line, taintedVariables)) {
                addFinding(vulnerabilities, fingerprints, filePath, i + 1, currentMethod,
                        "HTTP输入进入Go出站请求URL");
                continue;
            }

            RequestAssignment executedRequest = findExecutedRequest(line, taintedRequests);
            if (executedRequest != null) {
                addFinding(vulnerabilities, fingerprints, filePath, executedRequest.lineNumber, executedRequest.methodName,
                        "HTTP输入经http.NewRequest进入Go出站请求");
            }
        }

        return vulnerabilities;
    }

    private RequestAssignment parseTaintedRequestAssignment(String line,
                                                           Set<String> taintedVariables,
                                                           int lineNumber,
                                                           String methodName) {
        Matcher matcher = REQUEST_ASSIGNMENT_PATTERN.matcher(line);
        if (!matcher.find()) {
            return null;
        }
        List<String> args = GoDetectorSupport.sinkArguments(line, NEW_REQUEST_PATTERN);
        int urlArgIndex = line.contains("NewRequestWithContext") ? 2 : 1;
        if (args.size() <= urlArgIndex) {
            return null;
        }
        if (isTaintedUrlExpression(args.get(urlArgIndex), taintedVariables)) {
            return new RequestAssignment(matcher.group(1), lineNumber, methodName);
        }
        return null;
    }

    private boolean isDirectUnsafeRequest(String line, Set<String> taintedVariables) {
        if (DIRECT_SINK_PATTERN.matcher(line).find()) {
            List<String> args = GoDetectorSupport.sinkArguments(line, DIRECT_SINK_PATTERN);
            if (!args.isEmpty() && isTaintedUrlExpression(args.get(0), taintedVariables)) {
                return true;
            }
        }
        if (NEW_REQUEST_PATTERN.matcher(line).find()) {
            List<String> args = GoDetectorSupport.sinkArguments(line, NEW_REQUEST_PATTERN);
            int urlArgIndex = line.contains("NewRequestWithContext") ? 2 : 1;
            return args.size() > urlArgIndex && isTaintedUrlExpression(args.get(urlArgIndex), taintedVariables);
        }
        return false;
    }

    private RequestAssignment findExecutedRequest(String line, Map<String, RequestAssignment> taintedRequests) {
        if (!DO_PATTERN.matcher(line).find()) {
            return null;
        }
        List<String> args = GoDetectorSupport.sinkArguments(line, DO_PATTERN);
        if (args.isEmpty()) {
            return null;
        }
        String withoutLiterals = GoDetectorSupport.removeStringLiterals(args.get(0));
        for (Map.Entry<String, RequestAssignment> entry : taintedRequests.entrySet()) {
            if (GoDetectorSupport.containsIdentifier(withoutLiterals, entry.getKey())) {
                return entry.getValue();
            }
        }
        return null;
    }

    private boolean isTaintedUrlExpression(String expression, Set<String> taintedVariables) {
        return GoDetectorSupport.isTaintedExpression(
                expression,
                taintedVariables,
                new GoDetectorSupport.ExpressionSkipper() {
                    @Override
                    public boolean shouldSkip(String expression) {
                        return isValidatedUrlExpression(expression);
                    }
                });
    }

    private boolean isValidatedUrlExpression(String expression) {
        String lower = expression != null ? expression.toLowerCase(Locale.ROOT) : "";
        return lower.contains("safeurl(")
                || lower.contains("allowedurl(")
                || lower.contains("validateurl(")
                || lower.contains("alloweddomain(")
                || lower.contains("allowhost(");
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

    private static final class RequestAssignment {
        private final String variableName;
        private final int lineNumber;
        private final String methodName;

        private RequestAssignment(String variableName, int lineNumber, String methodName) {
            this.variableName = variableName;
            this.lineNumber = lineNumber;
            this.methodName = methodName;
        }
    }
}
