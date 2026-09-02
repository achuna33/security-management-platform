package com.codeaudit.code_audit_backend.audit.detector;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Go SQL injection detector for the lightweight artifact scan.
 * <p>
 * The detector intentionally keeps to high-confidence single-file patterns:
 * HTTP/framework input -> dynamic SQL construction -> database execution API.
 * </p>
 */
public class GoSqlInjectionDetector implements SecurityIssueDetector {

    private static final String TYPE = "SQL_INJECTION";
    private static final String SEVERITY = "high";
    private static final String DESCRIPTION = "可能的Go SQL注入漏洞：HTTP输入经动态SQL拼接进入数据库执行API。";
    private static final String RECOMMENDATION = "使用database/sql参数化查询或ORM绑定参数；排序字段、表名、列名等结构化输入必须做白名单校验。";
    private static final String SLINK = "go-sql-injection";

    private static final Pattern SQL_KEYWORD_PATTERN = Pattern.compile(
            "(?i)\\b(select|insert|update|delete|drop|create|alter|truncate|replace)\\b[\\s\\S]*\\b(from|into|set|where|values|table|join)\\b"
    );
    private static final Pattern SINK_PATTERN = Pattern.compile(
        "\\.(?:Query|QueryContext|QueryRow|QueryRowContext|Exec|ExecContext)\\s*\\("
    );

    @Override
    public List<VulnerabilityDTO> detect(String code, String language, String filePath) {
        List<VulnerabilityDTO> vulnerabilities = new ArrayList<VulnerabilityDTO>();
        if (!GoDetectorSupport.isGo(language, filePath) || code == null || code.trim().isEmpty()) {
            return vulnerabilities;
        }

        String[] lines = code.split("\\r?\\n", -1);
        Set<String> taintedVariables = GoDetectorSupport.collectTaintedVariables(lines);
        Map<String, SqlAssignment> sqlAssignments = new HashMap<String, SqlAssignment>();
        Set<String> fingerprints = new HashSet<String>();
        String currentMethod = "";

        for (int i = 0; i < lines.length; i++) {
            String line = GoDetectorSupport.stripLineComment(lines[i]);
            String functionName = GoDetectorSupport.functionName(line);
            if (functionName != null) {
                currentMethod = functionName;
            }
            if (line.trim().isEmpty()) {
                continue;
            }

            GoDetectorSupport.Assignment assignment = GoDetectorSupport.parseAssignment(line);
            if (assignment != null && isSqlConstruction(assignment.expression, taintedVariables)) {
                sqlAssignments.put(assignment.variableName,
                        new SqlAssignment(assignment.variableName, i + 1, currentMethod));
                continue;
            }

            if (!isSink(line) || isParameterizedSink(line)) {
                continue;
            }
            if (isDirectUnsafeSink(line, taintedVariables)) {
                addFinding(vulnerabilities, fingerprints, filePath, i + 1, currentMethod,
                        "HTTP输入经动态SQL进入Go数据库执行API");
                continue;
            }
            SqlAssignment executed = findExecutedAssignment(line, sqlAssignments);
            if (executed != null) {
                addFinding(vulnerabilities, fingerprints, filePath, executed.lineNumber, executed.methodName,
                        "动态SQL变量进入Go数据库执行API");
            }
        }

        return vulnerabilities;
    }

    private boolean isSqlConstruction(String expression, Set<String> taintedVariables) {
        if (!hasSqlIntent(expression) || !hasDynamicConstruction(expression)) {
            return false;
        }
        return GoDetectorSupport.isTaintedExpression(expression, taintedVariables);
    }

    private boolean isDirectUnsafeSink(String line, Set<String> taintedVariables) {
        if (!hasSqlIntent(line) || !hasDynamicConstruction(line)) {
            return false;
        }
        return GoDetectorSupport.isTaintedExpression(line, taintedVariables);
    }

    private SqlAssignment findExecutedAssignment(String sinkLine, Map<String, SqlAssignment> sqlAssignments) {
        String withoutLiterals = GoDetectorSupport.removeStringLiterals(sinkLine);
        for (Map.Entry<String, SqlAssignment> entry : sqlAssignments.entrySet()) {
            if (GoDetectorSupport.containsIdentifier(withoutLiterals, entry.getKey())) {
                return entry.getValue();
            }
        }
        return null;
    }

    private boolean isSink(String line) {
        return SINK_PATTERN.matcher(line).find();
    }

    private boolean hasSqlIntent(String text) {
        return SQL_KEYWORD_PATTERN.matcher(text != null ? text : "").find();
    }

    private boolean hasDynamicConstruction(String text) {
        String value = text != null ? text : "";
        String lower = value.toLowerCase(Locale.ROOT);
        return value.contains(" + ")
                || value.contains("+")
                || lower.contains("fmt.sprintf(")
                || lower.contains("strings.builder")
                || lower.contains(".writestring(");
    }

    private boolean isParameterizedSink(String line) {
        if (hasDynamicConstruction(line)) {
            return false;
        }
        String firstArg = GoDetectorSupport.firstSinkArgument(line, SINK_PATTERN);
        if (firstArg == null) {
            return false;
        }
        String trimmed = firstArg.trim();
        boolean literalSql = (trimmed.startsWith("\"") && trimmed.endsWith("\""))
                || (trimmed.startsWith("`") && trimmed.endsWith("`"));
        return literalSql && trimmed.contains("?") && line.indexOf(',', line.indexOf(trimmed)) > 0;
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

    private static final class SqlAssignment {
        private final String variableName;
        private final int lineNumber;
        private final String methodName;

        private SqlAssignment(String variableName, int lineNumber, String methodName) {
            this.variableName = variableName;
            this.lineNumber = lineNumber;
            this.methodName = methodName;
        }
    }
}
