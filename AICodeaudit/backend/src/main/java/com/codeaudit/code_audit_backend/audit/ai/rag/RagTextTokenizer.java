package com.codeaudit.code_audit_backend.audit.ai.rag;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * RAG 分词器。A1 升级：ASCII 词元内 camelCase 拆分、CJK 连续段按 bigram 切分。
 *
 * <p>升级动机：原实现把连续字母数字段当一个 token——{@code getUserById} 匹配不上查询
 * "user id"；中文连续段（如「鉴权在哪里」）整段成单根超长 token，中文查询对英文代码
 * 召回≈0。拆分后索引侧与查询侧同源共用 {@link #tokenize}，camelCase 子词与 CJK bigram
 * 均为匹配单元；查询侧额外经 {@link SecurityTermSynonyms} 做中英同义扩展
 * （仅查询侧，索引侧不扩，防倒排膨胀）。</p>
 */
final class RagTextTokenizer {

    private RagTextTokenizer() {
    }

    static List<String> tokenize(String text) {
        List<String> tokens = new ArrayList<String>();
        if (text == null || text.isEmpty()) {
            return tokens;
        }
        StringBuilder latin = new StringBuilder();
        StringBuilder cjk = new StringBuilder();
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (isCjk(c)) {
                flushLatin(latin, tokens);
                cjk.append(c);
            } else if (isAsciiWordChar(c)) {
                flushCjk(cjk, tokens);
                latin.append(c);
            } else {
                flushLatin(latin, tokens);
                flushCjk(cjk, tokens);
            }
        }
        flushLatin(latin, tokens);
        flushCjk(cjk, tokens);
        return tokens;
    }

    static Set<String> uniqueTokens(String text) {
        return new LinkedHashSet<String>(tokenize(text));
    }

    static List<String> chunk(String text, int size, int overlap) {
        List<String> chunks = new ArrayList<String>();
        if (text == null || text.trim().isEmpty()) {
            return chunks;
        }
        String normalized = text.replace("\r\n", "\n");
        int step = Math.max(1, size - Math.max(0, overlap));
        for (int start = 0; start < normalized.length(); start += step) {
            int end = Math.min(normalized.length(), start + size);
            String piece = normalized.substring(start, end).trim();
            if (!piece.isEmpty()) {
                chunks.add(piece);
            }
            if (end >= normalized.length()) {
                break;
            }
        }
        return chunks;
    }

    /** ASCII 词元出口：camelCase 拆分 + 小写 + 最小长度 2（沿用原规则）。 */
    private static void flushLatin(StringBuilder word, List<String> tokens) {
        if (word.length() == 0) {
            return;
        }
        List<String> parts = splitCamel(word.toString());
        word.setLength(0);
        for (int i = 0; i < parts.size(); i++) {
            String token = parts.get(i).toLowerCase(Locale.ROOT);
            if (token.length() >= 2) {
                tokens.add(token);
            }
        }
    }

    /** CJK 词元出口：连续段按 bigram 切分；单字不成词跳过（与最小长度 2 同口径）。 */
    private static void flushCjk(StringBuilder run, List<String> tokens) {
        if (run.length() == 0) {
            return;
        }
        for (int i = 0; i + 1 < run.length(); i++) {
            tokens.add(run.substring(i, i + 2));
        }
        run.setLength(0);
    }

    /**
     * camelCase 边界拆分：小写→大写（getUserById→get/User/By/Id）、大写串中出现
     * 「大写+小写」（HTTPServer→HTTP/Server、parseJWTToken→parse/JWT/Token）。
     * 纯大写/纯小写/数字粘连保持原样（md5、sha256、base64 不拆）。
     */
    private static List<String> splitCamel(String word) {
        List<String> parts = new ArrayList<String>();
        StringBuilder cur = new StringBuilder();
        for (int i = 0; i < word.length(); i++) {
            char c = word.charAt(i);
            if (Character.isUpperCase(c) && cur.length() > 0) {
                char prev = cur.charAt(cur.length() - 1);
                boolean nextLower = i + 1 < word.length()
                        && Character.isLowerCase(word.charAt(i + 1));
                if (Character.isLowerCase(prev) || nextLower) {
                    parts.add(cur.toString());
                    cur.setLength(0);
                }
            }
            cur.append(c);
        }
        if (cur.length() > 0) {
            parts.add(cur.toString());
        }
        return parts;
    }

    private static boolean isAsciiWordChar(char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
    }

    /** CJK 判定：汉字（含扩展区）。假名/谚文不切（本项目语料以中文注释/英文代码为主）。 */
    private static boolean isCjk(char c) {
        return Character.UnicodeScript.of(c) == Character.UnicodeScript.HAN;
    }
}
