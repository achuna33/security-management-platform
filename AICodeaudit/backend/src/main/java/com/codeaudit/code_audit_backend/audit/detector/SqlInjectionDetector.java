package com.codeaudit.code_audit_backend.audit.detector;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import lombok.extern.slf4j.Slf4j;

import java.time.LocalDateTime;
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
 * SQL 注入检测器：在单文件内做 Source → 传播 → Sink 污点追踪，
 * 仅在污点可达时报警，并为后续跨方法污点引擎补齐 methodName。
 */
@Slf4j
public class SqlInjectionDetector implements SecurityIssueDetector {
    private static final String TYPE = "SQL_INJECTION";
    private static final String SEVERITY = "high";
    private static final String DESCRIPTION = "可能的SQL注入漏洞：用户可控数据经污点传播参与SQL拼接或动态查询执行";
    private static final String RECOMMENDATION = "使用参数化查询、预编译语句或安全的ORM绑定参数，避免将用户输入拼接进SQL。";

    private static final Pattern REQUEST_SOURCE_PATTERN = Pattern.compile(
            "(?i)(request\\.getParameter|request\\.getHeader|request\\.getCookies|@RequestParam|@PathVariable|@RequestBody|req\\.(query|body|params|headers|cookies)|ctx\\.(query|request)|params\\[|\\$_(GET|POST|REQUEST|COOKIE)|input\\(|raw_input\\(|flask\\.request|request\\.(args|form|json|values|cookies)|self\\.get_argument)"
    );
    private static final Pattern SQL_KEYWORD_PATTERN = Pattern.compile(
            "(?i)\\b(select|insert|update|delete|drop|create|alter|truncate|merge|replace)\\b[\\s\\S]*\\b(from|into|set|where|values|table|join)\\b"
    );
    private static final Pattern SQL_ASSIGN_PATTERN = Pattern.compile(
            "(?i)\\b(sql|query|statement|whereClause|orderBy|condition|filter)\\b\\s*(=|:=|\\+=)"
    );
    private static final Pattern STRING_CONCAT_PATTERN = Pattern.compile("(?s)([+]|\\$\\{|%s|%\\(|\\.format\\(|StringBuilder|StringBuffer|append\\(|join\\()") ;
    private static final Pattern EXECUTION_SINK_PATTERN = Pattern.compile(
            "(?i)\\b(createQuery|createNativeQuery|executeQuery|executeUpdate|execute|queryForObject|queryForList|query|update|batchUpdate|prepareStatement|createStatement|rawQuery|execSQL|findBySql|namedQuery|run|executeSql)\\s*\\("
    );
    private static final Pattern SAFE_PARAMETERIZED_PATTERN = Pattern.compile(
            "(?i)(PreparedStatement|prepareStatement\\s*\\(|setString\\s*\\(|setInt\\s*\\(|setLong\\s*\\(|setObject\\s*\\(|NamedParameterJdbcTemplate|@Param\\b|\\?\\s*[,)]|:[a-zA-Z_][a-zA-Z0-9_]*|#\\{[a-zA-Z_][a-zA-Z0-9_.]*\\}|bind_param\\s*\\(|cursor\\.execute\\s*\\([^,]+,\\s*[^)]|execute\\s*\\([^,]+,\\s*[^)]|sequelize\\.query\\s*\\([^,]+,\\s*\\{[\\s\\S]*(replacements|bind))"
    );
    private static final Pattern STRING_LITERAL_PATTERN = Pattern.compile("(\\\"(?:\\\\.|[^\\\\\\\"])*\\\"|'(?:\\\\.|[^\\\\'])*')");
    private static final Pattern METHOD_SIGNATURE_PATTERN = Pattern.compile(
            "(?:public|protected|private)?\\s*(?:static\\s+)?(?:final\\s+)?(?:synchronized\\s+)?[\\w$\\[\\]<>., ?]+\\s+([A-Za-z_$][A-Za-z0-9_$]*)\\s*\\(([^)]*)\\)\\s*(?:throws[^{]+)?\\{"
    );
    private static final Pattern LEFT_HAND_ASSIGN_PATTERN = Pattern.compile(
            "(?i)(?:[a-zA-Z_$][a-zA-Z0-9_$.<>\\[\\]]+\\s+)?([a-zA-Z_$][a-zA-Z0-9_$]*)\\s*(?:\\+?=|:=)\\s*(?![=>])"
    );
    private static final Pattern APPEND_RECEIVER_PATTERN = Pattern.compile(
            "(?i)\\b([a-zA-Z_$][a-zA-Z0-9_$]*)\\s*\\.\\s*append\\s*\\("
    );
    private static final Pattern TO_STRING_ASSIGN_PATTERN = Pattern.compile(
            "(?i)(?:[a-zA-Z_$][a-zA-Z0-9_$.<>\\[\\]]+\\s+)?([a-zA-Z_$][a-zA-Z0-9_$]*)\\s*=\\s*([a-zA-Z_$][a-zA-Z0-9_$]*)\\s*\\.\\s*toString\\s*\\(\\s*\\)"
    );
    private static final Pattern ANNOTATED_REQUEST_PARAMETER_PATTERN = Pattern.compile(
            "(?i)@(RequestParam|PathVariable|RequestBody)\\b(?:\\s*\\([^)]*\\))?\\s+(?:final\\s+)?(?:[a-zA-Z_$][a-zA-Z0-9_$.<>\\[\\],?]*\\s+)+([a-zA-Z_$][a-zA-Z0-9_$]*)"
    );

    @Override
    public List<VulnerabilityDTO> detect(String code, String language, String filePath) {
        List<VulnerabilityDTO> vulnerabilities = new ArrayList<VulnerabilityDTO>();
        if (code == null || code.trim().isEmpty()) {
            return vulnerabilities;
        }

        String[] lines = code.split("\\r?\\n", -1);
        Set<String> taintedVariables = collectTaintedVariables(lines);
        Map<String, SqlAssignment> sqlAssignments = new HashMap<String, SqlAssignment>();
        Set<String> emittedFingerprints = new HashSet<String>();

        for (int index = 0; index < lines.length; index++) {
            String line = stripLineComment(lines[index]);
            if (line.trim().isEmpty()) {
                continue;
            }

            SqlAssignment assignment = parseSqlAssignment(line, index + 1);
            if (assignment != null) {
                SqlAssignment previous = sqlAssignments.get(assignment.variableName);
                if (previous == null || assignment.hasSqlKeyword) {
                    sqlAssignments.put(assignment.variableName, assignment);
                }
            }

            if (looksLikeUnsafeSqlLine(line, taintedVariables)) {
                addFinding(vulnerabilities, emittedFingerprints, lines, filePath, index + 1,
                        "污点数据参与SQL拼接");
                continue;
            }

            if (isExecutionSink(line)) {
                if (isParameterized(line)) {
                    continue;
                }
                if (isDirectUnsafeSink(line, taintedVariables)) {
                    addFinding(vulnerabilities, emittedFingerprints, lines, filePath, index + 1,
                            "污点数据经动态SQL进入数据库执行API");
                    continue;
                }
                SqlAssignment executedAssignment = findExecutedAssignment(line, sqlAssignments);
                if (executedAssignment != null && isUnsafeAssignment(executedAssignment.expression, taintedVariables)) {
                    addFinding(vulnerabilities, emittedFingerprints, lines, filePath, executedAssignment.lineNumber,
                            "污点数据经SQL变量进入数据库执行API");
                }
            }
        }

        return vulnerabilities;
    }

    /**
     * 固定点污点传播：HTTP Source → 赋值 / += / append / toString。
     */
    private Set<String> collectTaintedVariables(String[] lines) {
        Set<String> taintedVariables = new HashSet<String>();
        for (String rawLine : lines) {
            String line = stripLineComment(rawLine);
            if (REQUEST_SOURCE_PATTERN.matcher(line).find()) {
                taintedVariables.addAll(extractLeftHandVariables(line));
                taintedVariables.addAll(extractRequestParameterNames(line));
                taintedVariables.addAll(extractAnnotatedRequestVariables(line));
            }
        }

        boolean changed;
        do {
            changed = false;
            for (String rawLine : lines) {
                String line = stripLineComment(rawLine);
                String withoutLiterals = removeStringLiterals(line);

                if (REQUEST_SOURCE_PATTERN.matcher(line).find()
                        || containsAnyIdentifier(withoutLiterals, taintedVariables)) {
                    for (String variable : extractLeftHandVariables(line)) {
                        if (taintedVariables.add(variable)) {
                            changed = true;
                        }
                    }
                }

                Matcher appendMatcher = APPEND_RECEIVER_PATTERN.matcher(line);
                while (appendMatcher.find()) {
                    String receiver = appendMatcher.group(1);
                    if (containsAnyIdentifier(withoutLiterals, taintedVariables)
                            || REQUEST_SOURCE_PATTERN.matcher(line).find()) {
                        if (taintedVariables.add(receiver)) {
                            changed = true;
                        }
                    }
                }

                Matcher toStringMatcher = TO_STRING_ASSIGN_PATTERN.matcher(line);
                if (toStringMatcher.find()) {
                    String target = toStringMatcher.group(1);
                    String source = toStringMatcher.group(2);
                    if (taintedVariables.contains(source) && taintedVariables.add(target)) {
                        changed = true;
                    }
                }
            }
        } while (changed);

        return taintedVariables;
    }

    private boolean looksLikeUnsafeSqlLine(String line, Set<String> taintedVariables) {
        if (!hasSqlIntent(line) || isParameterized(line)) {
            return false;
        }
        return isUnsafeAssignment(line, taintedVariables) || isDirectUnsafeSink(line, taintedVariables);
    }

    private boolean isUnsafeAssignment(String expression, Set<String> taintedVariables) {
        if (!hasSqlIntent(expression) && !SQL_ASSIGN_PATTERN.matcher(expression).find()) {
            return false;
        }
        if (!hasDynamicSqlConstruction(expression)) {
            return false;
        }
        return REQUEST_SOURCE_PATTERN.matcher(expression).find()
                || containsAnyIdentifier(removeStringLiterals(expression), taintedVariables);
    }

    private boolean isDirectUnsafeSink(String line, Set<String> taintedVariables) {
        if (!isExecutionSink(line)) {
            return false;
        }
        String lower = line.toLowerCase(Locale.ROOT);
        if (lower.contains("preparestatement") && !hasDynamicSqlConstruction(line)) {
            return false;
        }
        String withoutLiterals = removeStringLiterals(line);
        boolean taintedReach = REQUEST_SOURCE_PATTERN.matcher(line).find()
                || containsAnyIdentifier(withoutLiterals, taintedVariables);
        if (!taintedReach) {
            return false;
        }
        return hasDynamicSqlConstruction(line)
                || hasSqlIntent(line)
                || SQL_ASSIGN_PATTERN.matcher(line).find()
                || containsAnyIdentifier(withoutLiterals, taintedVariables);
    }

    private boolean hasSqlIntent(String line) {
        return SQL_KEYWORD_PATTERN.matcher(line).find() || SQL_ASSIGN_PATTERN.matcher(line).find();
    }

    private boolean hasDynamicSqlConstruction(String line) {
        return STRING_CONCAT_PATTERN.matcher(line).find();
    }

    private boolean isExecutionSink(String line) {
        return EXECUTION_SINK_PATTERN.matcher(line).find();
    }

    private boolean isParameterized(String line) {
        return SAFE_PARAMETERIZED_PATTERN.matcher(line).find() && !line.contains(" + ") && !line.contains("${");
    }

    private SqlAssignment parseSqlAssignment(String line, int lineNumber) {
        Matcher matcher = Pattern.compile("(?i)\\b([a-zA-Z_$][a-zA-Z0-9_$]*)\\b\\s*(=|:=|\\+=)\\s*(.+)").matcher(line);
        if (!matcher.find()) {
            return null;
        }
        String variableName = matcher.group(1);
        if (!isSqlVariableName(variableName) && !hasSqlIntent(line)) {
            return null;
        }
        return new SqlAssignment(variableName, matcher.group(3), lineNumber, hasSqlIntent(line));
    }

    private SqlAssignment findExecutedAssignment(String line, Map<String, SqlAssignment> sqlAssignments) {
        String withoutLiterals = removeStringLiterals(line);
        for (Map.Entry<String, SqlAssignment> entry : sqlAssignments.entrySet()) {
            if (containsIdentifier(withoutLiterals, entry.getKey())) {
                return entry.getValue();
            }
        }
        return null;
    }

    private Set<String> extractLeftHandVariables(String line) {
        Set<String> variables = new HashSet<String>();
        Matcher matcher = LEFT_HAND_ASSIGN_PATTERN.matcher(line);
        while (matcher.find()) {
            variables.add(matcher.group(1));
        }
        return variables;
    }

    private Set<String> extractRequestParameterNames(String line) {
        Set<String> names = new HashSet<String>();
        Matcher matcher = Pattern.compile("(?i)(getParameter|getHeader|get_argument)\\s*\\(\\s*[\\\"']([a-zA-Z0-9_$.-]+)[\\\"']\\s*\\)").matcher(line);
        while (matcher.find()) {
            names.add(matcher.group(2));
        }
        return names;
    }

    private Set<String> extractAnnotatedRequestVariables(String line) {
        Set<String> variables = new HashSet<String>();
        Matcher matcher = ANNOTATED_REQUEST_PARAMETER_PATTERN.matcher(line);
        while (matcher.find()) {
            variables.add(matcher.group(2));
        }
        return variables;
    }

    private boolean containsAnyIdentifier(String text, Set<String> identifiers) {
        for (String identifier : identifiers) {
            if (containsIdentifier(text, identifier)) {
                return true;
            }
        }
        return false;
    }

    private boolean containsIdentifier(String text, String identifier) {
        if (identifier == null || identifier.isEmpty()) {
            return false;
        }
        return Pattern.compile("(?<![a-zA-Z0-9_$])" + Pattern.quote(identifier) + "(?![a-zA-Z0-9_$])").matcher(text).find();
    }

    private boolean isSqlVariableName(String variableName) {
        String lower = variableName.toLowerCase(Locale.ROOT);
        return lower.contains("sql") || lower.contains("query") || lower.contains("stmt")
                || lower.contains("statement") || lower.contains("where") || lower.contains("order")
                || lower.contains("condition") || lower.contains("filter");
    }

    private String stripLineComment(String line) {
        boolean inSingleQuote = false;
        boolean inDoubleQuote = false;
        for (int i = 0; i < line.length() - 1; i++) {
            char current = line.charAt(i);
            if (current == '\\') {
                i++;
                continue;
            }
            if (current == '\'' && !inDoubleQuote) {
                inSingleQuote = !inSingleQuote;
            } else if (current == '"' && !inSingleQuote) {
                inDoubleQuote = !inDoubleQuote;
            } else if (!inSingleQuote && !inDoubleQuote && current == '/' && line.charAt(i + 1) == '/') {
                return line.substring(0, i);
            }
        }
        return line;
    }

    private String removeStringLiterals(String text) {
        return STRING_LITERAL_PATTERN.matcher(text).replaceAll(" ");
    }

    private String resolveEnclosingMethodName(String[] lines, int lineNumber) {
        if (lines == null || lineNumber <= 0) {
            return "";
        }
        int index = Math.min(lineNumber, lines.length) - 1;
        for (int i = index; i >= 0; i--) {
            String line = stripLineComment(lines[i]);
            Matcher matcher = METHOD_SIGNATURE_PATTERN.matcher(line);
            if (matcher.find() && !isControlStatement(line)) {
                return matcher.group(1) != null ? matcher.group(1).trim() : "";
            }
        }
        return "";
    }

    private boolean isControlStatement(String line) {
        String trimmed = line.trim();
        return trimmed.startsWith("if ")
                || trimmed.startsWith("if(")
                || trimmed.startsWith("for ")
                || trimmed.startsWith("for(")
                || trimmed.startsWith("while ")
                || trimmed.startsWith("while(")
                || trimmed.startsWith("switch ")
                || trimmed.startsWith("switch(")
                || trimmed.startsWith("catch ")
                || trimmed.startsWith("catch(");
    }

    private void addFinding(List<VulnerabilityDTO> vulnerabilities,
                            Set<String> emittedFingerprints,
                            String[] lines,
                            String filePath,
                            int lineNumber,
                            String reason) {
        String fingerprint = TYPE + ":" + lineNumber;
        if (!emittedFingerprints.add(fingerprint)) {
            return;
        }
        String methodName = resolveEnclosingMethodName(lines, lineNumber);
        VulnerabilityDTO vulnerability = new VulnerabilityDTO();
        vulnerability.setType(TYPE);
        vulnerability.setSeverity(SEVERITY);
        vulnerability.setLine(String.valueOf(lineNumber));
        vulnerability.setFile(filePath);
        vulnerability.setMethodName(methodName);
        // 检测器已完成单文件 Source→Sink 污点确认；跨方法结果由流水线覆盖
        vulnerability.setHit(Boolean.TRUE);
        vulnerability.setDescription(DESCRIPTION + "（" + reason + "）");
        vulnerability.setRecommendation(RECOMMENDATION);
        vulnerability.setStatus("open");
        vulnerability.setDetectedTime(LocalDateTime.now());
        vulnerabilities.add(vulnerability);
    }

    private static final class SqlAssignment {
        private final String variableName;
        private final String expression;
        private final int lineNumber;
        private final boolean hasSqlKeyword;

        private SqlAssignment(String variableName, String expression, int lineNumber, boolean hasSqlKeyword) {
            this.variableName = variableName;
            this.expression = expression;
            this.lineNumber = lineNumber;
            this.hasSqlKeyword = hasSqlKeyword;
        }
    }
}
