package com.codeaudit.code_audit_backend.audit.ai;

import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * 巡检深审请求包归一化（查询期派生与深审落库共用，见
 * {@code VulnerabilityServiceImpl#deriveHttpRequestsFromPatrolDeep} 与
 * {@code EntryPatrolDeepAuditService#escalate}）。
 *
 * <p>深审的 {@code poc_request} 是自由文本，实测三种残缺形态：请求行缺 HTTP 版本
 * （{@code POST /api/x?id=1}——{@link PocRouteConsistency#parseRequestLine} 要求带版本
 * 才解析得到，缺版本时路由一致性校验整段跳过）、缺 Host 头、LF 换行。这里只补<b>形态</b>
 * 不补<b>事实</b>：缺 Host 补 {@code {{host}}} 占位（与对话审计 poc_http_request 模板、
 * 前端路由模板同一占位名，由使用方填写），不猜主机名；首行不是请求行（散文 / curl /
 * 碎片）时原样返回，不把非报文文本改写成报文。</p>
 */
public final class HttpRequestPacketNormalizer {

    /** 缺 Host 时补的占位（poc_http_request 提示词模板与前端路由模板同一占位名）。 */
    public static final String HOST_PLACEHOLDER = "{{host}}";

    /** adjustments 取值：补了 HTTP 版本 / 补了 Host 占位 / 换行统一为 CRLF。 */
    public static final String ADJUST_VERSION = "version";
    public static final String ADJUST_HOST = "host";
    public static final String ADJUST_CRLF = "crlf";

    private static final Pattern REQUEST_LINE_WITH_VERSION = Pattern.compile(
            "^([A-Za-z]{3,10})[ \\t]+(\\S+)[ \\t]+(HTTP/[0-9]+(?:\\.[0-9]+)?)$");
    /** origin-form 请求目标必须以 / 开头：curl 命令、散文首行不会被当成缺版本的请求行。 */
    private static final Pattern REQUEST_LINE_WITHOUT_VERSION = Pattern.compile(
            "^([A-Za-z]{3,10})[ \\t]+(/\\S*)$");
    private static final Pattern HOST_HEADER = Pattern.compile("(?i)^host[ \\t]*:");

    private HttpRequestPacketNormalizer() {
    }

    /** 归一化结果：text 为可直接脱敏/下发的报文；adjustments 列出补了什么（空 = 原样）。 */
    public static final class Result {
        private final String text;
        private final List<String> adjustments;

        Result(String text, List<String> adjustments) {
            this.text = text;
            this.adjustments = Collections.unmodifiableList(new ArrayList<String>(adjustments));
        }

        public String getText() {
            return text;
        }

        public List<String> getAdjustments() {
            return adjustments;
        }
    }

    /**
     * 归一化后的报文包成 {@code UnifiedFinding.httpRequests} 的元素形态（{@code [{raw: ...}]}），
     * 供深审落库把请求包写进统一口径；空白输入返回空列表。
     */
    public static List<Map<String, Object>> toPacket(String raw) {
        Result normalized = normalize(raw);
        if (normalized == null) {
            return Collections.emptyList();
        }
        Map<String, Object> packet = new LinkedHashMap<String, Object>();
        packet.put("raw", normalized.getText());
        return Collections.singletonList(packet);
    }

    /** 空白输入返回 null（调用方按「无请求包」处理）。 */
    public static Result normalize(String raw) {
        if (!StringUtils.hasText(raw)) {
            return null;
        }
        String[] lines = splitLines(raw);
        String requestLine = lines[0].trim();
        if (!REQUEST_LINE_WITH_VERSION.matcher(requestLine).matches()
                && !REQUEST_LINE_WITHOUT_VERSION.matcher(requestLine).matches()) {
            return new Result(raw, Collections.<String>emptyList());
        }
        List<String> adjustments = new ArrayList<String>();
        lines[0] = requestLine;
        if (!REQUEST_LINE_WITH_VERSION.matcher(requestLine).matches()) {
            lines[0] = requestLine + " HTTP/1.1";
            adjustments.add(ADJUST_VERSION);
        }
        if (!hasHostHeader(lines)) {
            List<String> withHost = new ArrayList<String>(lines.length + 1);
            withHost.add(lines[0]);
            withHost.add("Host: " + HOST_PLACEHOLDER);
            withHost.addAll(Arrays.asList(lines).subList(1, lines.length));
            lines = withHost.toArray(new String[0]);
            adjustments.add(ADJUST_HOST);
        }
        if (raw.indexOf("\r\n") < 0) {
            adjustments.add(ADJUST_CRLF);
        }
        return new Result(String.join("\r\n", lines), adjustments);
    }

    /** 换行统一为 LF，去掉首部空行（请求行必须在首行）；尾部空行（空正文的分隔行）与正文中间的空行原样保留。 */
    private static String[] splitLines(String raw) {
        String unified = raw.replace("\r\n", "\n").replace('\r', '\n');
        int start = 0;
        while (start < unified.length() && unified.charAt(start) == '\n') {
            start++;
        }
        return unified.substring(start).split("\n", -1);
    }

    /** 只看请求行之后到首个空行之间的头部区：正文里出现 {@code Host:} 文本不算 Host 头。 */
    private static boolean hasHostHeader(String[] lines) {
        for (int i = 1; i < lines.length; i++) {
            String line = lines[i];
            if (line.trim().isEmpty()) {
                break;
            }
            if (HOST_HEADER.matcher(line).find()) {
                return true;
            }
        }
        return false;
    }
}
