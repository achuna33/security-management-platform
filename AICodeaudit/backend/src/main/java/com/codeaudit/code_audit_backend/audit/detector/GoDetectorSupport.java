package com.codeaudit.code_audit_backend.audit.detector;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Shared lexical helpers for lightweight Go detectors.
 */
final class GoDetectorSupport {

    private static final Pattern SOURCE_PATTERN = Pattern.compile(
            "(?:\\b(?:c|ctx|req|request|r)\\s*\\.\\s*(?:Query|DefaultQuery|QueryParam|FormValue|PostFormValue|PathValue|Param|PostForm|GetHeader|Cookie)\\s*\\("
                    + "|\\b(?:r|req|request)\\s*\\.\\s*URL\\s*\\.\\s*Query\\s*\\(\\s*\\)\\s*\\.\\s*Get\\s*\\("
                    + ")"
    );
    private static final Pattern ASSIGNMENT_PATTERN = Pattern.compile(
            "(?:^|[;{])\\s*(?:var\\s+)?([A-Za-z_][A-Za-z0-9_]*)\\s*(?::=|=)\\s*(.+)"
    );
    private static final Pattern FUNC_PATTERN = Pattern.compile(
            "^\\s*func\\s+(?:\\([^)]*\\)\\s*)?([A-Za-z_][A-Za-z0-9_]*)\\s*\\("
    );
    private static final Pattern STRING_LITERAL_PATTERN = Pattern.compile(
            "\"(?:\\\\.|[^\\\\\"])*\"|`[^`]*`"
    );

    private GoDetectorSupport() {
    }

    static boolean isGo(String language, String filePath) {
        String normalizedLanguage = language != null ? language.trim().toLowerCase(Locale.ROOT) : "";
        String normalizedPath = filePath != null ? filePath.trim().toLowerCase(Locale.ROOT) : "";
        return "go".equals(normalizedLanguage)
                || "golang".equals(normalizedLanguage)
                || normalizedPath.endsWith(".go");
    }

    static String functionName(String line) {
        Matcher matcher = FUNC_PATTERN.matcher(line != null ? line : "");
        return matcher.find() ? matcher.group(1) : null;
    }

    static Assignment parseAssignment(String line) {
        Matcher matcher = ASSIGNMENT_PATTERN.matcher(line != null ? line : "");
        if (!matcher.find()) {
            return null;
        }
        return new Assignment(matcher.group(1), matcher.group(2));
    }

    static Set<String> collectTaintedVariables(String[] lines) {
        return collectTaintedVariables(lines, null);
    }

    static Set<String> collectTaintedVariables(String[] lines, ExpressionSkipper skipper) {
        Set<String> tainted = new HashSet<String>();
        if (lines == null) {
            return tainted;
        }
        boolean changed;
        do {
            changed = false;
            for (String rawLine : lines) {
                String line = stripLineComment(rawLine);
                Assignment assignment = parseAssignment(line);
                if (assignment == null || shouldSkip(skipper, assignment.expression)) {
                    continue;
                }
                if (isSourceExpression(assignment.expression)
                        || containsAnyIdentifier(removeStringLiterals(assignment.expression), tainted)) {
                    if (tainted.add(assignment.variableName)) {
                        changed = true;
                    }
                }
            }
        } while (changed);
        return tainted;
    }

    static boolean isSourceExpression(String expression) {
        return SOURCE_PATTERN.matcher(expression != null ? expression : "").find();
    }

    static boolean isTaintedExpression(String expression, Set<String> taintedVariables) {
        return isTaintedExpression(expression, taintedVariables, null);
    }

    static boolean isTaintedExpression(String expression, Set<String> taintedVariables, ExpressionSkipper skipper) {
        if (expression == null || expression.trim().isEmpty() || shouldSkip(skipper, expression)) {
            return false;
        }
        return isSourceExpression(expression)
                || containsAnyIdentifier(removeStringLiterals(expression), taintedVariables);
    }

    static List<String> sinkArguments(String line, Pattern sinkPattern) {
        Matcher matcher = sinkPattern.matcher(line != null ? line : "");
        if (!matcher.find()) {
            return new ArrayList<String>();
        }
        int start = matcher.end();
        List<String> args = new ArrayList<String>();
        StringBuilder current = new StringBuilder();
        int depth = 0;
        boolean inDouble = false;
        boolean inBacktick = false;
        for (int i = start; i < line.length(); i++) {
            char c = line.charAt(i);
            char prev = i > 0 ? line.charAt(i - 1) : '\0';
            if (c == '"' && !inBacktick && prev != '\\') {
                inDouble = !inDouble;
            } else if (c == '`' && !inDouble) {
                inBacktick = !inBacktick;
            }
            if (!inDouble && !inBacktick) {
                if (c == '(') {
                    depth++;
                } else if (c == ')') {
                    if (depth == 0) {
                        addArgument(args, current);
                        return args;
                    }
                    depth--;
                } else if (c == ',' && depth == 0) {
                    addArgument(args, current);
                    current.setLength(0);
                    continue;
                }
            }
            current.append(c);
        }
        return args;
    }

    static String firstSinkArgument(String line, Pattern sinkPattern) {
        List<String> args = sinkArguments(line, sinkPattern);
        return args.isEmpty() ? null : args.get(0);
    }

    static String stripLineComment(String line) {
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

    static String removeStringLiterals(String text) {
        return STRING_LITERAL_PATTERN.matcher(text != null ? text : "").replaceAll("\"\"");
    }

    static boolean containsAnyIdentifier(String text, Set<String> identifiers) {
        if (text == null || identifiers == null || identifiers.isEmpty()) {
            return false;
        }
        for (String identifier : identifiers) {
            if (containsIdentifier(text, identifier)) {
                return true;
            }
        }
        return false;
    }

    static boolean containsIdentifier(String text, String identifier) {
        if (text == null || identifier == null || identifier.isEmpty()) {
            return false;
        }
        return Pattern.compile("\\b" + Pattern.quote(identifier) + "\\b").matcher(text).find();
    }

    static String literalValue(String expression) {
        if (expression == null) {
            return null;
        }
        String trimmed = expression.trim();
        if ((trimmed.startsWith("\"") && trimmed.endsWith("\""))
                || (trimmed.startsWith("`") && trimmed.endsWith("`"))) {
            return trimmed.substring(1, trimmed.length() - 1);
        }
        return null;
    }

    static VulnerabilityDTO finding(String type,
                                    String severity,
                                    String description,
                                    String recommendation,
                                    String slink,
                                    String filePath,
                                    int lineNumber,
                                    String methodName) {
        VulnerabilityDTO vulnerability = new VulnerabilityDTO();
        vulnerability.setType(type);
        vulnerability.setSeverity(severity);
        vulnerability.setDescription(description);
        vulnerability.setRecommendation(recommendation);
        vulnerability.setStatus("open");
        vulnerability.setDetectedTime(LocalDateTime.now());
        vulnerability.setFile(filePath);
        vulnerability.setLine(String.valueOf(lineNumber));
        vulnerability.setMethodName(methodName != null ? methodName : "");
        vulnerability.setHit(Boolean.TRUE);
        vulnerability.setSlink(slink);
        return vulnerability;
    }

    private static boolean shouldSkip(ExpressionSkipper skipper, String expression) {
        return skipper != null && skipper.shouldSkip(expression);
    }

    private static void addArgument(List<String> args, StringBuilder current) {
        String value = current.toString().trim();
        if (!value.isEmpty()) {
            args.add(value);
        }
    }

    interface ExpressionSkipper {
        boolean shouldSkip(String expression);
    }

    static final class Assignment {
        final String variableName;
        final String expression;

        private Assignment(String variableName, String expression) {
            this.variableName = variableName;
            this.expression = expression;
        }
    }
}
