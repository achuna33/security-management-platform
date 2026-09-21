package com.codeaudit.common.log;

import java.io.IOException;
import java.io.StringWriter;
import java.io.Writer;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.regex.Pattern;

/**
 * 日志脱敏 Writer：按行应用脱敏正则（值替换为 {@code ***}），是 worker 日志
 * 进入文件/读取响应的唯一入盘路径（通道契约 B2：脱敏在编排侧单点执行）。
 *
 * 按行缓冲处理：凭据串跨块被切断时不会遗漏（块边界不出行）。
 * 规则 = 正则 + 替换模板（模板引用规则自己的捕获组，如 {@code $1***} 保留键名）。
 * 默认规则集覆盖：
 * <ul>
 *   <li>凭据类请求头（X-Worker-Token / X-Internal-Token / X-Heartbeat-Token / Authorization）</li>
 *   <li>键值对（token/secret/password/passwd/apikey/api_key = ...）</li>
 *   <li>URL 凭据段（scheme://user:pass@host → scheme://***:***@host）</li>
 * </ul>
 * 绝对路径显式保留（排障必需的内网信息，非凭据）。额外规则的约定：自带捕获组
 * {$code $1}=需要保留的部分，模板统一追加 {@code ***}。
 */
public final class RedactingWriter extends Writer {

    public static final String MASK = "***";

    /** 一条脱敏规则：正则 + 替换模板（模板须自带捕获组引用）。 */
    public static final class Rule {
        final Pattern pattern;
        final String replacement;

        public Rule(Pattern pattern, String replacement) {
            this.pattern = pattern;
            this.replacement = replacement;
        }

        public static Rule maskValue(String regex) {
            // 约定：正则须含组 1（保留的键名/前缀部分）
            return new Rule(Pattern.compile(regex), "$1" + MASK);
        }
    }

    private static final List<Rule> DEFAULT_RULES = buildDefaultRules();

    private final Writer delegate;
    private final List<Rule> rules;
    private final StringBuilder lineBuffer = new StringBuilder(256);

    public RedactingWriter(Writer delegate) {
        this(delegate, null);
    }

    public RedactingWriter(Writer delegate, List<Rule> extraRules) {
        this.delegate = delegate;
        this.rules = new ArrayList<>(DEFAULT_RULES);
        if (extraRules != null) {
            this.rules.addAll(extraRules);
        }
    }

    /** 默认脱敏规则集（不可变副本），供规则表测试与配置文档引用。 */
    public static List<Rule> defaultRules() {
        return buildDefaultRules();
    }

    private static List<Rule> buildDefaultRules() {
        List<Rule> rules = new ArrayList<>();
        // 凭据类请求头：header: value → header: ***（值打码到行尾，Bearer 等含空格方案不漏脱）
        rules.add(new Rule(Pattern.compile(
                "(?i)\\b(x-worker-token|x-internal-token|x-heartbeat-token|authorization)(\\s*[:=]\\s*\"?)[^\\r\\n]*"),
                "$1$2" + MASK));
        // 键值对：token=abc / "password": "abc" → 保留键名，值打码
        rules.add(Rule.maskValue(
                "(?i)\\b((?:token|secret|password|passwd|apikey|api_key)[\"']?\\s*[:=]\\s*[\"']?)([^\\s\"',;]+)"));
        // URL 凭据段：scheme://user:pass@ → scheme://***:***@
        rules.add(new Rule(Pattern.compile(
                "(?i)\\b([a-z][a-z0-9+.-]*://)([^/@\\s:]+):([^@\\s]+)@"),
                "$1" + MASK + ":" + MASK + "@"));
        return Collections.unmodifiableList(rules);
    }

    @Override
    public synchronized void write(char[] cbuf, int off, int len) throws IOException {
        for (int i = off; i < off + len; i++) {
            char c = cbuf[i];
            if (c == '\n') {
                lineBuffer.append(c);
                writeRedactedLine();
            } else {
                lineBuffer.append(c);
                // 防御无换行的超长行占内存：行缓冲同样有界
                if (lineBuffer.length() >= 64 * 1024) {
                    writeRedactedLine();
                }
            }
        }
    }

    private void writeRedactedLine() throws IOException {
        String line = lineBuffer.toString();
        lineBuffer.setLength(0);
        delegate.write(redact(line));
    }

    @Override
    public synchronized void flush() throws IOException {
        if (lineBuffer.length() > 0) {
            writeRedactedLine();
        }
        delegate.flush();
    }

    @Override
    public synchronized void close() throws IOException {
        flush();
        delegate.close();
    }

    /** 对文本应用全部规则（顺序应用，前序结果可被后序规则继续处理）。 */
    public String redact(String text) {
        if (text == null || text.isEmpty()) {
            return text;
        }
        String current = text;
        for (Rule rule : rules) {
            current = rule.pattern.matcher(current).replaceAll(rule.replacement);
        }
        return current;
    }
}
