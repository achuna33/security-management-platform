package com.codeaudit.code_audit_backend.utils;

import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 将流式 answer 增量按 &lt;think&gt; / &lt;redacted_thinking&gt; 拆成思考区与正文区，便于 SSE 实时展示深度思考。
 */
public final class StreamThinkAnswerSplitter {

    private static final Pattern START_TAG = Pattern.compile(
            "<(?:think|redacted_thinking)\\b[^>]*>",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern END_TAG = Pattern.compile(
            "</(?:think|redacted_thinking)>",
            Pattern.CASE_INSENSITIVE);

    private final StringBuilder raw = new StringBuilder();
    private int emittedThinkingLen = 0;
    private int emittedAnswerLen = 0;

    public void reset() {
        raw.setLength(0);
        emittedThinkingLen = 0;
        emittedAnswerLen = 0;
    }

    /**
     * @return 本次 chunk 应追加到前端 thinking / answer 缓冲区的增量（可能为空字符串）
     */
    public Delta appendAnswerChunk(String chunk) {
        if (chunk == null || chunk.isEmpty()) {
            return Delta.empty();
        }
        raw.append(chunk);
        Parsed parsed = parsePartial(raw.toString());
        String thinkingDelta = suffixAfter(parsed.thinking, emittedThinkingLen);
        emittedThinkingLen = parsed.thinking.length();
        String answerDelta = suffixAfter(parsed.answer, emittedAnswerLen);
        emittedAnswerLen = parsed.answer.length();
        return new Delta(thinkingDelta, answerDelta);
    }

    static Parsed parsePartial(String text) {
        if (text == null || text.isEmpty()) {
            return new Parsed("", "");
        }
        Matcher start = START_TAG.matcher(text);
        if (!start.find()) {
            return new Parsed("", text);
        }
        int bodyStart = start.end();
        Matcher end = END_TAG.matcher(text.substring(bodyStart));
        if (!end.find()) {
            return new Parsed(text.substring(bodyStart), "");
        }
        int bodyEnd = bodyStart + end.start();
        String thinking = text.substring(bodyStart, bodyEnd).trim();
        String answer = text.substring(bodyStart + end.end()).trim();
        return new Parsed(thinking, answer);
    }

    private static String suffixAfter(String full, int emittedLen) {
        if (full == null || full.length() <= emittedLen) {
            return "";
        }
        return full.substring(emittedLen);
    }

    public static final class Delta {
        private final String thinkingDelta;
        private final String answerDelta;

        public Delta(String thinkingDelta, String answerDelta) {
            this.thinkingDelta = thinkingDelta != null ? thinkingDelta : "";
            this.answerDelta = answerDelta != null ? answerDelta : "";
        }

        public static Delta empty() {
            return new Delta("", "");
        }

        public String getThinkingDelta() {
            return thinkingDelta;
        }

        public String getAnswerDelta() {
            return answerDelta;
        }

        public boolean isEmpty() {
            return thinkingDelta.isEmpty() && answerDelta.isEmpty();
        }
    }

    static final class Parsed {
        final String thinking;
        final String answer;

        Parsed(String thinking, String answer) {
            this.thinking = thinking != null ? thinking : "";
            this.answer = answer != null ? answer : "";
        }
    }
}
