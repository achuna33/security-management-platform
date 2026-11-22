package com.codeaudit.code_audit_backend.audit.ai;

import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * PoC HTTP 报文请求行与入口清单权威路由的一致性校验（AVUL-SAST-00022004 整改）。
 *
 * <p>背景：AI 审计输出的 poc_http_request 曾出现幻觉路由（报文打
 * {@code POST /api/resource/file/upload}，而代码真实入口是
 * {@code @PostMapping("/api/resource/file/avatar")}）——提示词禁令
 * （「禁止编造代码中不存在的路由」）对 LLM 无强制力，需要输出侧确定性校验。</p>
 *
 * <p>口径约束：</p>
 * <ul>
 *   <li>只在「权威路由事实可得」时裁决：请求行解析失败或事实为空 → 不一致==false（跳过，现行为）；</li>
 *   <li>只校验请求行（方法 + 路径）：注解别名形参（@RequestParam("file") MultipartFile f）与
 *       DTO 绑定是入口画像的既有盲区，参数名级校验会误拦，不做；</li>
 *   <li>路由含 {@code {var}} 路径变量段按通配比对；Spring 变体展开（类前缀 × 方法值 × 动词）
 *       产出多条事实，任一命中即一致；事实动词未知（@RequestMapping 无 method 属性）跳过动词比对。</li>
 * </ul>
 */
public final class PocRouteConsistency {

    private PocRouteConsistency() {
    }

    /** 请求行：METHOD SP request-target SP HTTP-version（RFC 7230 §3.1.1；origin-form 与 absolute-form 均收）。 */
    private static final Pattern REQUEST_LINE_RE =
            Pattern.compile("(?m)^\\s*([A-Za-z]{3,10})\\s+(\\S+)\\s+HTTP/[0-9.]+\\s*$");

    /** 请求行解析结果；method/path 均为大写/去查询串的归一值。 */
    public static final class RequestLine {
        private final String method;
        private final String path;

        RequestLine(String method, String path) {
            this.method = method;
            this.path = path;
        }

        public String getMethod() {
            return method;
        }

        public String getPath() {
            return path;
        }
    }

    /** 入口清单权威路由事实（EntryRecord.route/httpMethod 的比对投影）。 */
    public static final class RouteFact {
        private final String httpMethod;
        private final String route;
        private final String filePath;
        private final String methodName;
        /**
         * V2 参数事实：入口可枚举的请求参数名（形参名 ∪ 注解别名）；
         * {@link #paramFactsComplete} 为 false 时无意义。
         */
        private final Set<String> acceptedParams;
        /**
         * V2 参数事实完备标记：paramFactsVersion≥2 且无对象绑定形参且有可枚举参数——
         * 只有完备事实才做参数级裁决（旧清单/DTO 绑定入口不裁决）。
         */
        private final boolean paramFactsComplete;

        public RouteFact(String httpMethod, String route, String filePath, String methodName) {
            this(httpMethod, route, filePath, methodName, null, false);
        }

        public RouteFact(String httpMethod, String route, String filePath, String methodName,
                         Set<String> acceptedParams, boolean paramFactsComplete) {
            this.httpMethod = httpMethod != null ? httpMethod.trim().toUpperCase(Locale.ROOT) : null;
            this.route = route;
            this.filePath = filePath;
            this.methodName = methodName;
            this.acceptedParams = acceptedParams != null
                    ? Collections.unmodifiableSet(new LinkedHashSet<String>(acceptedParams))
                    : Collections.<String>emptySet();
            this.paramFactsComplete = paramFactsComplete;
        }

        public String getHttpMethod() {
            return httpMethod;
        }

        public String getRoute() {
            return route;
        }

        public String getFilePath() {
            return filePath;
        }

        public String getMethodName() {
            return methodName;
        }

        public Set<String> getAcceptedParams() {
            return acceptedParams;
        }

        public boolean isParamFactsComplete() {
            return paramFactsComplete;
        }
    }

    /**
     * 从 PoC 报文文本解析首个请求行；无合法请求行（纯 curl/碎片/空）返回 null=不可校验。
     */
    public static RequestLine parseRequestLine(String pocText) {
        if (!StringUtils.hasText(pocText)) {
            return null;
        }
        Matcher m = REQUEST_LINE_RE.matcher(pocText);
        if (!m.find()) {
            return null;
        }
        String method = m.group(1).toUpperCase(Locale.ROOT);
        String path = normalizePath(stripAuthority(m.group(2)));
        if (path == null || path.isEmpty()) {
            return null;
        }
        return new RequestLine(method, path);
    }

    /**
     * 请求行是否与任一权威路由事实一致（路径必比；动词在事实已知时必比）。
     */
    public static boolean matches(RequestLine line, List<RouteFact> facts) {
        if (line == null || facts == null || facts.isEmpty()) {
            return true;
        }
        for (RouteFact fact : facts) {
            if (fact == null || !StringUtils.hasText(fact.getRoute())) {
                continue;
            }
            if (!pathMatches(line.getPath(), fact.getRoute())) {
                continue;
            }
            if (fact.getHttpMethod() == null || fact.getHttpMethod().isEmpty()
                    || fact.getHttpMethod().equalsIgnoreCase(line.getMethod())) {
                return true;
            }
        }
        return false;
    }

    // ------------------------------------------------------------------
    // 参数级一致性（AVUL-SAST-00022004 整改·参数也要符合代码内容）
    // ------------------------------------------------------------------

    /** multipart 字段名：name="file" / name=file（filename= 不是字段名，不采）。 */
    private static final Pattern MULTIPART_NAME_RE =
            Pattern.compile("(?i)content-disposition\\s*:\\s*form-data\\s*;\\s*name\\s*=\\s*\"([^\"]+)\"");
    /** form-urlencoded / query 键值对分隔。 */
    private static final Pattern FORM_PAIR_RE = Pattern.compile("([A-Za-z0-9_.\\-\\[\\]]+)\\s*=");

    /**
     * 从 PoC 报文提取请求侧参数名：请求行查询串 + form-urlencoded 体键 + multipart
     * 字段名 + JSON 体顶层键（仅 Content-Type 为 json 时解析顶层；嵌套键不算）。
     * 提取不到返回空集=无可校验参数（不裁决）。
     */
    public static Set<String> parseParamNames(String pocText) {
        Set<String> params = new LinkedHashSet<String>();
        if (!StringUtils.hasText(pocText)) {
            return params;
        }
        String text = pocText;
        // 请求行查询串
        Matcher requestLine = REQUEST_LINE_RE.matcher(text);
        String body = text;
        String contentType = null;
        if (requestLine.find()) {
            String target = requestLine.group(2);
            int queryAt = target.indexOf('?');
            if (queryAt >= 0) {
                collectPairNames(target.substring(queryAt + 1), params);
            }
            int bodyStart = text.indexOf('\n', requestLine.end());
            body = bodyStart >= 0 ? text.substring(bodyStart + 1) : "";
        }
        // 头部：Content-Type（截到空行）
        int blankLine = body.indexOf("\n\r\n") >= 0 ? body.indexOf("\n\r\n") : body.indexOf("\n\n");
        String headers = blankLine >= 0 ? body.substring(0, blankLine) : "";
        Matcher typeMatcher = Pattern.compile("(?i)^content-type\\s*:\\s*(.+)$",
                Pattern.MULTILINE).matcher(headers);
        if (typeMatcher.find()) {
            contentType = typeMatcher.group(1).trim().toLowerCase(Locale.ROOT);
        }
        String bodyOnly = blankLine >= 0 ? body.substring(blankLine).trim() : "";
        if (contentType != null && contentType.contains("application/json")) {
            collectJsonTopLevelKeys(bodyOnly, params);
        } else if (contentType != null && contentType.contains("multipart/form-data")) {
            Matcher name = MULTIPART_NAME_RE.matcher(bodyOnly);
            while (name.find() && params.size() < MAX_PARAMS) {
                addParamName(params, name.group(1));
            }
        } else if (contentType != null && contentType.contains("application/x-www-form-urlencoded")) {
            collectPairNames(bodyOnly, params);
        }
        return params;
    }

    /**
     * 参数级裁决（请求行须已与事实路径匹配——路径不符时由路由门禁管辖）：
     * 入口参数集完备（V2 且无对象绑定）时，POC 参数名与入口参数集<b>交集非空即过</b>——
     * 完全不相交（如 scene vs file）说明没有一个字段能绑定，判不符；多带的冗余参数
     * （服务端会忽略）不误拦。事实不完备/POC 无参数/解析失败 → 不裁决。
     */
    public static boolean paramsMismatch(RequestLine line, String pocText, List<RouteFact> facts) {
        Set<String> accepted = acceptedParamsOf(line, facts);
        if (accepted.isEmpty()) {
            return false; // 无完备参数事实：不裁决
        }
        Set<String> pocParams = parseParamNames(pocText);
        if (pocParams.isEmpty()) {
            return false; // POC 无可校验参数（载荷可能全在路径/文件名里）：不裁决
        }
        for (String p : pocParams) {
            if (accepted.contains(p)) {
                return false; // 交集非空：至少一个字段可绑定
            }
        }
        return true;
    }

    /** 与请求行路径匹配的入口事实中，完备参数集的并集（空=无完备事实）。 */
    public static Set<String> acceptedParamsOf(RequestLine line, List<RouteFact> facts) {
        Set<String> accepted = new LinkedHashSet<String>();
        if (line == null || facts == null) {
            return accepted;
        }
        for (RouteFact fact : facts) {
            if (fact == null || !fact.isParamFactsComplete()
                    || !StringUtils.hasText(fact.getRoute())
                    || !pathMatches(line.getPath(), fact.getRoute())) {
                continue;
            }
            accepted.addAll(fact.getAcceptedParams());
        }
        return accepted;
    }

    /**
     * 提示词用中性事实段（AGENTS.md 口径：只陈述路由/参数事实与报文格式要求，
     * 不含任何漏洞暗示；「事实不裁决漏洞结论」）。facts 为空返回 null=不注入。
     */
    public static String renderFactsPrompt(List<RouteFact> facts) {
        List<String> lines = renderRouteLines(facts);
        if (lines == null) {
            return null;
        }
        return "### 入口路由事实（服务端从入口清单冻结确定性提取——事实不裁决漏洞结论）\n"
                + String.join("\n", lines)
                + renderParamLinesSuffix(facts)
                + "\npoc_http_request 的请求行（HTTP 方法与路径）必须取自上述权威路由；"
                + "请求参数名（表单字段/查询参数/JSON 顶层键）必须取自上述入口参数。";
    }

    /**
     * 结构化补全轮的路由纠偏段：指出上一轮报文请求行与权威路由不一致，要求重写。
     * 中性表述（格式纠偏），不涉及漏洞结论。facts 为空返回 null。
     */
    public static String renderRouteRepairBlock(List<RouteFact> facts) {
        List<String> lines = renderRouteLines(facts);
        if (lines == null) {
            return null;
        }
        return "### PoC 路由纠偏（结构化补全专项）\n"
                + "上一轮 poc_http_request 的请求行与入口清单权威路由不一致。权威路由事实：\n"
                + String.join("\n", lines) + "\n"
                + "请在补全输出中重写 poc_http_request：请求行的方法与路径必须取自上述权威路由，"
                + "报文其余部分基于已见代码证据组织。";
    }

    /**
     * 结构化补全轮的参数纠偏段（参数级校准）：请求行已对，但请求参数名没有一个
     * 能被入口形参绑定。中性表述；载荷内容（如穿越串怎么放）不在此裁决——
     * 只纠正参数名与入口签名的关系。无可枚举参数事实返回 null。
     */
    public static String renderParamRepairBlock(RequestLine line, List<RouteFact> facts) {
        Set<String> accepted = acceptedParamsOf(line, facts);
        if (accepted.isEmpty()) {
            return null;
        }
        return "### PoC 参数纠偏（结构化补全专项）\n"
                + "上一轮 poc_http_request 的请求参数名与入口形参对不上——没有一个字段能被"
                + "入口方法绑定。入口参数事实（形参名 ∪ 注解别名）：\n- "
                + String.join("、", accepted) + "\n"
                + "请在补全输出中重写 poc_http_request：表单字段名/查询参数名/JSON 顶层键"
                + "必须取自上述入口参数（multipart 的文件字段名同样取自形参名，"
                + "文件名载荷仍按利用步骤构造）。";
    }

    /**
     * 展示层用期望路由串（如「POST /api/resource/file/avatar（avatar）」）；多变体去重后分号连接。
     */
    public static String describeRoutes(List<RouteFact> facts) {
        List<String> lines = renderRouteLines(facts);
        if (lines == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        for (String line : lines) {
            if (sb.length() > 0) {
                sb.append("；");
            }
            sb.append(line.startsWith("- ") ? line.substring(2) : line);
        }
        return sb.toString();
    }

    // ------------------------------------------------------------------
    // 参数名提取辅助
    // ------------------------------------------------------------------

    /** 参数名提取上限（防超长报文把集合撑爆）。 */
    private static final int MAX_PARAMS = 24;

    private static void addParamName(Set<String> params, String name) {
        String trimmed = name != null ? name.trim() : "";
        if (!trimmed.isEmpty() && trimmed.length() <= 64) {
            params.add(trimmed);
        }
    }

    /** form-urlencoded 键值对键名（k=v / k=v&k2=v2，多行也逐行扫）。 */
    private static void collectPairNames(String text, Set<String> params) {
        if (!StringUtils.hasText(text)) {
            return;
        }
        Matcher pair = FORM_PAIR_RE.matcher(text);
        while (pair.find() && params.size() < MAX_PARAMS) {
            addParamName(params, pair.group(1));
        }
    }

    /**
     * JSON 体顶层键（单遍状态机：花括号深度计数 + 字符串闭合跟踪；嵌套对象的键不算
     * ——那属于 DTO 内部结构，签名层不可枚举）。仅采纳 depth==1 处紧跟 ':' 的字符串。
     */
    private static void collectJsonTopLevelKeys(String body, Set<String> params) {
        if (!StringUtils.hasText(body) || !body.trim().startsWith("{")) {
            return;
        }
        int depth = 0;
        boolean inString = false;
        boolean escaped = false;
        StringBuilder currentString = null;
        String lastClosedKey = null;
        for (int i = 0; i < body.length() && params.size() < MAX_PARAMS; i++) {
            char c = body.charAt(i);
            if (escaped) {
                escaped = false;
                if (currentString != null) {
                    currentString.append(c);
                }
                continue;
            }
            if (c == '\\') {
                escaped = true;
                if (currentString != null) {
                    currentString.append(c);
                }
                continue;
            }
            if (c == '"') {
                if (inString && currentString != null && depth == 1) {
                    lastClosedKey = currentString.toString();
                }
                inString = !inString;
                currentString = inString ? new StringBuilder() : null;
                continue;
            }
            if (inString) {
                if (currentString != null) {
                    currentString.append(c);
                }
                continue;
            }
            if (c == '{' || c == '[') {
                depth++;
                continue;
            }
            if (c == '}' || c == ']') {
                depth--;
                continue;
            }
            if (depth == 1 && c == ':' && lastClosedKey != null) {
                addParamName(params, lastClosedKey);
                lastClosedKey = null;
            } else if (!Character.isWhitespace(c)) {
                lastClosedKey = null;
            }
        }
    }

    // ------------------------------------------------------------------
    // 路径比对
    // ------------------------------------------------------------------

    /** 段级比对：{@code {var}} / {@code {var:[0-9]+}} 段作非空通配，其余字面相等。 */
    static boolean pathMatches(String pocPath, String route) {
        String[] pocSegments = splitSegments(pocPath);
        String[] routeSegments = splitSegments(route);
        if (pocSegments.length != routeSegments.length) {
            return false;
        }
        for (int i = 0; i < routeSegments.length; i++) {
            String rs = routeSegments[i];
            if (isPathVariable(rs)) {
                if (pocSegments[i].isEmpty()) {
                    return false;
                }
                continue;
            }
            if (!rs.equals(pocSegments[i])) {
                return false;
            }
        }
        return true;
    }

    private static boolean isPathVariable(String segment) {
        return segment.startsWith("{") && segment.endsWith("}") && segment.length() >= 2;
    }

    private static String[] splitSegments(String path) {
        String normalized = normalizePath(path);
        if (normalized == null) {
            return new String[0];
        }
        if ("/".equals(normalized)) {
            return new String[]{""};
        }
        return normalized.substring(1).split("/");
    }

    /** 去查询串/fragment/尾斜杠；空与非法（无头斜杠）返回 null。 */
    static String normalizePath(String raw) {
        if (raw == null) {
            return null;
        }
        String p = raw.trim();
        int cut = p.indexOf('?');
        if (cut >= 0) {
            p = p.substring(0, cut);
        }
        cut = p.indexOf('#');
        if (cut >= 0) {
            p = p.substring(0, cut);
        }
        while (p.length() > 1 && p.endsWith("/")) {
            p = p.substring(0, p.length() - 1);
        }
        if (p.isEmpty() || "/".equals(p)) {
            return "/";
        }
        if (!p.startsWith("/")) {
            return null;
        }
        return p;
    }

    /** absolute-form 请求目标（http://host/path）→ origin-form 路径。 */
    private static String stripAuthority(String target) {
        if (target == null) {
            return null;
        }
        String t = target.trim();
        int schemeEnd = t.indexOf("://");
        if (schemeEnd <= 0) {
            return t;
        }
        int pathStart = t.indexOf('/', schemeEnd + 3);
        if (pathStart < 0) {
            return "/";
        }
        return t.substring(pathStart);
    }

    private static List<String> renderRouteLines(List<RouteFact> facts) {
        if (facts == null || facts.isEmpty()) {
            return null;
        }
        Set<String> seen = new LinkedHashSet<String>();
        for (RouteFact fact : facts) {
            if (fact == null || !StringUtils.hasText(fact.getRoute())) {
                continue;
            }
            String method = StringUtils.hasText(fact.getHttpMethod()) ? fact.getHttpMethod() : "ANY";
            seen.add("- " + method + " " + normalizePath(fact.getRoute())
                    + (StringUtils.hasText(fact.getMethodName()) ? "（" + fact.getMethodName() + "）" : ""));
        }
        return seen.isEmpty() ? null : new ArrayList<String>(seen);
    }

    /** 完备参数事实行后缀（无可枚举参数时不追加——对象绑定入口不虚构参数清单）。 */
    private static String renderParamLinesSuffix(List<RouteFact> facts) {
        Set<String> accepted = new LinkedHashSet<String>();
        for (RouteFact fact : facts) {
            if (fact != null && fact.isParamFactsComplete()) {
                accepted.addAll(fact.getAcceptedParams());
            }
        }
        return accepted.isEmpty() ? "" : "\n- 入口参数（形参名 ∪ 注解别名）：" + String.join("、", accepted);
    }
}
