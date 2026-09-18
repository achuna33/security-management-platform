package com.codeaudit.code_audit_backend.audit.detector;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * PHP P0 污点模式检测器。
 *
 * 这是 PHP_SAST 的第一阶段兜底能力：在 nikic/php-parser Worker 接入前，
 * 对单文件内常见 Source -> 变量传播 -> Sink 做保守识别。
 */
public class PhpTaintPatternDetector implements SecurityIssueDetector {

    private static final Pattern PHP_VARIABLE_PATTERN = Pattern.compile("\\$[A-Za-z_][A-Za-z0-9_]*");
    private static final Pattern ASSIGNMENT_PATTERN = Pattern.compile(
            "\\s*(\\$[A-Za-z_][A-Za-z0-9_]*)\\s*\\.?=(?!=)\\s*(.+?);?\\s*$");
    private static final Pattern SOURCE_PATTERN = Pattern.compile(
            "(?i)(\\$_(GET|POST|REQUEST|COOKIE|FILES|SERVER)\\b|php://input|\\$request\\s*->\\s*(input|get|query|post|all)\\s*\\(|request\\s*\\(\\s*\\)\\s*->\\s*(input|get|query|post|param)\\s*\\(|\\binput\\s*\\(|->\\s*param\\s*\\()"
    );
    private static final Pattern WEAK_PROPAGATOR_PATTERN = Pattern.compile(
            "(?i)\\b(trim|urldecode|rawurldecode|strval|sprintf|implode|join|json_decode)\\s*\\("
    );
    private static final Pattern STRONG_SQL_NUMERIC_SANITIZER_PATTERN = Pattern.compile(
            "(?i)(intval\\s*\\(|floatval\\s*\\(|filter_var\\s*\\([^,]+,\\s*FILTER_VALIDATE_(INT|FLOAT)\\b|\\(\\s*(int|integer|float|double)\\s*\\))"
    );
    private static final Pattern SQL_PARAMETERIZED_PATTERN = Pattern.compile(
            "(?i)(->\\s*prepare\\s*\\(|->\\s*bind(Value|Param)\\s*\\(|bind_param\\s*\\(|DB::\\s*select\\s*\\([^,]+,\\s*\\[)"
    );
    private static final Pattern SQL_SINK_PATTERN = Pattern.compile(
            "(?i)(mysqli_query\\s*\\(|->\\s*(query|exec)\\s*\\(|DB::\\s*(select|statement|raw)\\s*\\(|->\\s*(whereRaw|orWhereRaw|selectRaw|orderByRaw|havingRaw)\\s*\\(|Db::\\s*(query|execute|raw)\\s*\\()"
    );
    private static final Pattern COMMAND_SINK_PATTERN = Pattern.compile(
            "(?i)\\b(system|exec|shell_exec|passthru|popen|proc_open)\\s*\\("
    );
    private static final Pattern CODE_SINK_PATTERN = Pattern.compile(
            "(?i)\\b(eval|assert)\\s*\\("
    );
    private static final Pattern INCLUDE_SINK_PATTERN = Pattern.compile(
            "(?i)\\b(include|require|include_once|require_once)\\b"
    );
    private static final Pattern FILE_SINK_PATTERN = Pattern.compile(
            "(?i)\\b(file_get_contents|fopen|readfile|file_put_contents|unlink|move_uploaded_file)\\s*\\("
    );
    private static final Pattern UNSERIALIZE_SINK_PATTERN = Pattern.compile("(?i)\\bunserialize\\s*\\(");
    private static final Pattern XSS_SINK_PATTERN = Pattern.compile("(?i)(\\becho\\b|\\bprint\\b|\\{!!)");
    private static final Pattern HTML_ESCAPE_PATTERN = Pattern.compile("(?i)\\b(htmlspecialchars|htmlentities|e)\\s*\\(");
    private static final Pattern FUNCTION_START_PATTERN = Pattern.compile("(?i)\\bfunction\\s+[A-Za-z_]");

    @Override
    public List<VulnerabilityDTO> detect(String code, String language, String filePath) {
        List<VulnerabilityDTO> findings = new ArrayList<VulnerabilityDTO>();
        if (!isPhp(language, filePath) || code == null || code.trim().isEmpty()) {
            return findings;
        }

        String[] lines = code.split("\\r?\\n", -1);
        Map<Integer, Set<String>> lineTaintMap = buildLineTaintMap(lines);
        Set<String> emitted = new HashSet<String>();
        for (int i = 0; i < lines.length; i++) {
            String line = stripComment(lines[i]);
            Set<String> scopeTaint = lineTaintMap.getOrDefault(i, Collections.<String>emptySet());
            if (line.trim().isEmpty() || !taintReaches(line, scopeTaint)) {
                continue;
            }
            int lineNumber = i + 1;
            if (SQL_SINK_PATTERN.matcher(line).find() && !isSqlSanitized(line)) {
                addFinding(findings, emitted, filePath, lineNumber,
                        "SQL_INJECTION", "high",
                        "PHP SQL 注入：用户输入未经参数绑定进入数据库执行或 Raw SQL API",
                        "使用 PDO prepare/bind、Laravel Query Builder 参数绑定或 ThinkPHP 参数绑定，避免拼接 SQL。");
                continue;
            }
            if (COMMAND_SINK_PATTERN.matcher(line).find() && !line.toLowerCase(Locale.ROOT).contains("escapeshellarg(")) {
                addFinding(findings, emitted, filePath, lineNumber,
                        "COMMAND_INJECTION", "critical",
                        "PHP 命令执行：用户输入进入系统命令执行函数",
                        "避免拼接系统命令；必须执行时使用白名单参数并配合 escapeshellarg。");
                continue;
            }
            if (CODE_SINK_PATTERN.matcher(line).find()) {
                addFinding(findings, emitted, filePath, lineNumber,
                        "CODE_EXECUTION", "critical",
                        "PHP 代码执行：用户输入进入 eval/assert 等动态代码执行点",
                        "移除动态代码执行；使用显式分支、白名单映射或安全解释器。");
                continue;
            }
            if (INCLUDE_SINK_PATTERN.matcher(line).find()) {
                addFinding(findings, emitted, filePath, lineNumber,
                        "FILE_INCLUSION", "high",
                        "PHP 文件包含：用户输入影响 include/require 路径",
                        "使用固定模板映射或白名单文件名，禁止用户输入直接控制包含路径。");
                continue;
            }
            if (UNSERIALIZE_SINK_PATTERN.matcher(line).find()) {
                addFinding(findings, emitted, filePath, lineNumber,
                        "UNSAFE_DESERIALIZATION", "high",
                        "PHP 反序列化：用户输入进入 unserialize",
                        "避免对用户输入调用 unserialize；改用 JSON，并校验结构和类型。");
                continue;
            }
            if (FILE_SINK_PATTERN.matcher(line).find() && !line.toLowerCase(Locale.ROOT).contains("basename(")) {
                addFinding(findings, emitted, filePath, lineNumber,
                        "PATH_TRAVERSAL", "high",
                        "PHP 路径穿越：用户输入影响文件读写或删除路径",
                        "使用固定根目录、realpath 边界校验和白名单文件名。");
                continue;
            }
            if (XSS_SINK_PATTERN.matcher(line).find() && !HTML_ESCAPE_PATTERN.matcher(line).find()) {
                addFinding(findings, emitted, filePath, lineNumber,
                        "XSS", "high",
                        "PHP XSS：用户输入进入原样输出上下文",
                        "HTML 输出使用 htmlspecialchars/htmlentities；Blade 中避免 `{!! !!}` 输出用户数据。");
            }
        }
        return findings;
    }

    private Set<String> collectTaintedVariables(String[] lines) {
        Set<String> tainted = new HashSet<String>();
        boolean changed;
        do {
            changed = false;
            for (String raw : lines) {
                String line = stripComment(raw);
                Matcher assignment = ASSIGNMENT_PATTERN.matcher(line);
                if (!assignment.find()) {
                    continue;
                }
                String left = assignment.group(1);
                String right = assignment.group(2);
                if (SOURCE_PATTERN.matcher(right).find()
                        || containsTaintedVariable(right, tainted)
                        || (WEAK_PROPAGATOR_PATTERN.matcher(right).find() && containsTaintedVariable(right, tainted))) {
                    if (!isStrongSanitizer(right) && tainted.add(left)) {
                        changed = true;
                    }
                }
            }
        } while (changed);
        return tainted;
    }

    private Map<Integer, Set<String>> buildLineTaintMap(String[] lines) {
        Map<Integer, Set<String>> result = new HashMap<Integer, Set<String>>();
        List<int[]> scopes = findFunctionScopes(lines);
        Set<Integer> covered = new HashSet<Integer>();
        for (int[] scope : scopes) {
            String[] scopeLines = Arrays.copyOfRange(lines, scope[0], scope[1]);
            Set<String> tainted = collectTaintedVariables(scopeLines);
            for (int i = scope[0]; i < scope[1]; i++) {
                result.put(i, tainted);
                covered.add(i);
            }
        }
        List<String> fileLevelLines = new ArrayList<String>();
        List<Integer> fileLevelIndices = new ArrayList<Integer>();
        for (int i = 0; i < lines.length; i++) {
            if (!covered.contains(i)) {
                fileLevelLines.add(lines[i]);
                fileLevelIndices.add(i);
            }
        }
        if (!fileLevelLines.isEmpty()) {
            Set<String> tainted = collectTaintedVariables(fileLevelLines.toArray(new String[0]));
            for (int idx : fileLevelIndices) {
                result.put(idx, tainted);
            }
        }
        return result;
    }

    private boolean taintReaches(String line, Set<String> taintedVariables) {
        return SOURCE_PATTERN.matcher(line).find() || containsTaintedVariable(line, taintedVariables);
    }

    /** Returns [startLine, endLine) ranges for each function/method body in the file. */
    private List<int[]> findFunctionScopes(String[] lines) {
        List<int[]> scopes = new ArrayList<int[]>();
        for (int i = 0; i < lines.length; i++) {
            if (FUNCTION_START_PATTERN.matcher(lines[i]).find()) {
                int depth = 0;
                int start = i;
                for (int j = i; j < lines.length; j++) {
                    for (char c : lines[j].toCharArray()) {
                        if (c == '{') depth++;
                        else if (c == '}') depth--;
                    }
                    if (depth > 0 && j > start) {
                        continue;
                    }
                    if (depth == 0 && j >= start) {
                        scopes.add(new int[]{start, j + 1});
                        i = j;
                        break;
                    }
                }
            }
        }
        return scopes;
    }

    private boolean containsTaintedVariable(String line, Set<String> taintedVariables) {
        if (line == null || taintedVariables == null || taintedVariables.isEmpty()) {
            return false;
        }
        Matcher matcher = PHP_VARIABLE_PATTERN.matcher(removeStringLiterals(line));
        while (matcher.find()) {
            if (taintedVariables.contains(matcher.group())) {
                return true;
            }
        }
        return false;
    }

    private boolean isSqlSanitized(String line) {
        if (SQL_PARAMETERIZED_PATTERN.matcher(line).find()) {
            return true;
        }
        return STRONG_SQL_NUMERIC_SANITIZER_PATTERN.matcher(line).find()
                && !line.contains(".")
                && !line.contains("{$");
    }

    private boolean isStrongSanitizer(String expression) {
        return STRONG_SQL_NUMERIC_SANITIZER_PATTERN.matcher(expression).find()
                || expression.toLowerCase(Locale.ROOT).contains("filter_var(");
    }

    private void addFinding(List<VulnerabilityDTO> findings,
                            Set<String> emitted,
                            String filePath,
                            int line,
                            String type,
                            String severity,
                            String description,
                            String recommendation) {
        String fingerprint = type + "|" + filePath + "|" + line;
        if (!emitted.add(fingerprint)) {
            return;
        }
        VulnerabilityDTO dto = new VulnerabilityDTO();
        dto.setFile(filePath);
        dto.setLine(String.valueOf(line));
        dto.setMethodName("php-file-scope");
        dto.setType(type);
        dto.setSeverity(severity);
        dto.setStatus("open");
        dto.setDetectedTime(LocalDateTime.now());
        dto.setDescription(description);
        dto.setRecommendation(recommendation);
        dto.setHit(Boolean.TRUE);
        dto.setSlink("php-taint-pattern");
        findings.add(dto);
    }

    private boolean isPhp(String language, String filePath) {
        String normalized = language == null ? "" : language.trim().toLowerCase(Locale.ROOT);
        return "php".equals(normalized)
                || (filePath != null && filePath.toLowerCase(Locale.ROOT).endsWith(".php"));
    }

    private String stripComment(String line) {
        if (line == null) {
            return "";
        }
        // strip /* ... */ inline block comments first
        String s = line.replaceAll("/\\*.*?\\*/", "");
        // strip // and # line comments
        int slashSlash = s.indexOf("//");
        int hash = s.indexOf('#');
        int lineCommentPos = -1;
        if (slashSlash >= 0 && hash >= 0) {
            lineCommentPos = Math.min(slashSlash, hash);
        } else if (slashSlash >= 0) {
            lineCommentPos = slashSlash;
        } else if (hash >= 0) {
            lineCommentPos = hash;
        }
        if (lineCommentPos >= 0) {
            return s.substring(0, lineCommentPos);
        }
        return s;
    }

    private String removeStringLiterals(String line) {
        if (line == null) {
            return "";
        }
        return line.replaceAll("\"(?:\\\\.|[^\\\\\"])*\"", "\"\"")
                .replaceAll("'(?:\\\\.|[^\\\\'])*'", "''");
    }
}
