package com.codeaudit.code_audit_backend.utils;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 校验 Cypher 语句是否为只读查询，禁止 CREATE / DELETE / MERGE 等写操作。
 */
public final class CypherQueryValidator {

    private static final Pattern FORBIDDEN_KEYWORDS = Pattern.compile(
            "\\b(CREATE|MERGE|DELETE|DETACH\\s+DELETE|SET|REMOVE|FOREACH|DROP|LOAD\\s+CSV|"
                    + "INSERT|UPDATE|TRUNCATE|GRANT|DENY|REVOKE|ALTER|RENAME|CALL\\s*\\{|CALL)\\b",
            Pattern.CASE_INSENSITIVE);

    private CypherQueryValidator() {
    }

    /**
     * 校验语句为只读查询；不通过时抛出 {@link IllegalArgumentException}。
     */
    public static void assertReadOnly(String cypherQuery) {
        if (cypherQuery == null || cypherQuery.trim().isEmpty()) {
            throw new IllegalArgumentException("查询语句不能为空");
        }

        String normalized = stripCommentsAndStrings(cypherQuery.trim());
        if (containsMultipleStatements(normalized)) {
            throw new IllegalArgumentException("不允许执行多条语句");
        }

        Matcher matcher = FORBIDDEN_KEYWORDS.matcher(normalized);
        if (matcher.find()) {
            throw new IllegalArgumentException(
                    "仅允许只读查询（如 MATCH、RETURN），禁止 CREATE、DELETE、SET、MERGE、CALL 等写操作或过程调用");
        }
    }

    /**
     * 校验语句为 ∪ 图幂等物化写入：仅允许 MERGE（可携带 ON CREATE/ON MATCH SET 子句）。
     * 独立 CREATE/SET/DELETE/CALL 等仍拒绝——写入通道只对图写入器开放且不可挪作他用。
     */
    public static void assertMergeWrite(String cypherQuery) {
        if (cypherQuery == null || cypherQuery.trim().isEmpty()) {
            throw new IllegalArgumentException("写入语句不能为空");
        }
        String normalized = stripCommentsAndStrings(cypherQuery.trim());
        if (containsMultipleStatements(normalized)) {
            throw new IllegalArgumentException("不允许执行多条语句");
        }
        // MERGE 与其携带的 ON CREATE/ON MATCH SET 是幂等物化的合法形态，摘除后按禁词扫描
        String remainder = normalized
                .replaceAll("(?i)\\bMERGE\\b", " ")
                .replaceAll("(?i)\\bON\\s+(?:CREATE|MATCH)\\s+SET\\b", " ");
        Matcher matcher = FORBIDDEN_KEYWORDS.matcher(remainder);
        if (matcher.find()) {
            throw new IllegalArgumentException(
                    "∪ 图写入仅允许 MERGE 幂等写入（可含 ON CREATE/MATCH SET），禁止 "
                            + matcher.group().trim());
        }
    }

    private static boolean containsMultipleStatements(String normalized) {
        int idx = normalized.indexOf(';');
        if (idx < 0) {
            return false;
        }
        return normalized.substring(idx + 1).trim().length() > 0;
    }

    /**
     * 移除注释与字符串字面量，避免误判或绕过关键字检测。
     */
    static String stripCommentsAndStrings(String query) {
        StringBuilder sb = new StringBuilder(query.length());
        int i = 0;
        int len = query.length();
        while (i < len) {
            char c = query.charAt(i);
            if (c == '/' && i + 1 < len && query.charAt(i + 1) == '/') {
                i += 2;
                while (i < len && query.charAt(i) != '\n') {
                    i++;
                }
            } else if (c == '/' && i + 1 < len && query.charAt(i + 1) == '*') {
                i += 2;
                while (i + 1 < len && !(query.charAt(i) == '*' && query.charAt(i + 1) == '/')) {
                    i++;
                }
                i = Math.min(i + 2, len);
            } else if (c == '\'' || c == '"') {
                char quote = c;
                i++;
                while (i < len) {
                    if (query.charAt(i) == quote) {
                        if (i + 1 < len && query.charAt(i + 1) == quote) {
                            i += 2;
                        } else {
                            i++;
                            break;
                        }
                    } else {
                        i++;
                    }
                }
                sb.append(' ');
            } else {
                sb.append(c);
                i++;
            }
        }
        return sb.toString();
    }
}
