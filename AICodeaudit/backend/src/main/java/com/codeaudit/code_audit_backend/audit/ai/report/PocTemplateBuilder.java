package com.codeaudit.code_audit_backend.audit.ai.report;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 确认漏洞的 PoC 请求模板生成——复现辅助，非自动化验证。
 *
 * 输入：入口类型/框架（pathResults 调用链首节点）+ 逐路径污点源证据中的参数名
 * （如 request->only(['hostname','database',…])）+ 漏洞类型语义。
 * 输出：结构化请求模板（方法/推断路由/参数→类型化载荷/预期效果/curl 一行命令）。
 *
 * 口径约束：
 * - 只为「存在漏洞」结论生成（待复核/误报不生成）；
 * - 路由由框架约定（ThinkPHP app/controller/action）推断，标记 inferred=true 并提示以实际路由为准；
 * - 载荷字符集控制在 shell 双引号安全范围（无 " ` $），保证 curl 模板可直接复制；
 * - 仅用于已授权测试场景。
 */
public final class PocTemplateBuilder {

    private PocTemplateBuilder() {
    }

    /** 污点参数提取上限（防长 only() 列表撑爆模板）。 */
    private static final int MAX_PARAMS = 8;
    private static final int MAX_REQUESTS = 2;

    // request->only(['a','b']) / param('a') / input('a') 等取参调用
    private static final Pattern ONLY_CALL_RE =
            Pattern.compile("(?i)(?:only|param|post|get|input)\\s*\\(\\s*\\[?\\s*((?:['\"][^'\"()]{1,48}['\"]\\s*,?\\s*){1,12})");
    // 兜底：$data['field'] / $row["col"] 形式的键名
    private static final Pattern BRACKET_KEY_RE =
            Pattern.compile("\\$[A-Za-z_]\\w*\\[['\"]([A-Za-z0-9_.\\-]{1,48})['\"]\\]");

    /** 生成 PoC 模板；无法推导 HTTP 入口（非 controller）或无确认结论时返回 null。 */
    public static Map<String, Object> build(VulnerabilityDTO v,
                                            List<Map<String, Object>> paths,
                                            String entryType,
                                            String framework) {
        if (v == null || !StringUtils.hasText(v.getFile()) || !StringUtils.hasText(v.getMethodName())) {
            return null;
        }
        String path = routeOf(v.getFile(), v.getMethodName());
        boolean controllerEntry = "controller".equalsIgnoreCase(String.valueOf(entryType));
        if (path == null && !controllerEntry) {
            // 入口非 HTTP 控制器且无法从文件路径推断路由——不给模板（诚实面）
            return null;
        }
        List<Map<String, Object>> requests = new ArrayList<Map<String, Object>>();
        List<Map<String, Object>> evidencePaths = paths != null ? paths : new ArrayList<Map<String, Object>>();
        if (evidencePaths.isEmpty()) {
            // 无逐路径证据时仍给一条骨架模板（参数为空，由复测者补全）
            requests.add(request(v, path, new LinkedHashSet<String>(), null));
        } else {
            Set<String> seenParamSets = new LinkedHashSet<String>();
            for (Map<String, Object> p : evidencePaths) {
                if (requests.size() >= MAX_REQUESTS) {
                    break;
                }
                Object source = p.get("sourceEvidence");
                Set<String> params = extractParams(source != null ? String.valueOf(source) : null);
                String key = params.toString();
                if (!seenParamSets.add(key)) {
                    continue; // 同参数集去重
                }
                Object sink = p.get("sinkEvidence");
                requests.add(request(v, path, params, sink != null ? String.valueOf(sink) : null));
            }
        }
        if (requests.isEmpty()) {
            return null;
        }
        Map<String, Object> out = new LinkedHashMap<String, Object>();
        out.put("inferred", Boolean.TRUE);
        out.put("note", "由入口类型/框架约定与污点参数推导的复现模板；路由为推断值，执行前请以目标实际路由为准，仅用于已授权测试");
        out.put("requests", requests);
        return out;
    }

    // ------------------------------------------------------------------
    // 路由推断
    // ------------------------------------------------------------------

    /**
     * 控制器文件 → 框架路由（ThinkPHP 约定）：
     * app/{app}/controller/[/子目录/]Controller.php#action → /{app}/[子目录.]controller小写/action。
     * 非 controller 目录结构返回 null。
     */
    static String routeOf(String file, String method) {
        if (!StringUtils.hasText(file) || !StringUtils.hasText(method)) {
            return null;
        }
        String normalized = file.trim().replace('\\', '/');
        if (normalized.startsWith("./") || normalized.startsWith("/")) {
            normalized = normalized.replaceFirst("^\\./?", "");
        }
        String[] segments = normalized.split("/");
        int controllerIdx = -1;
        for (int i = 0; i < segments.length; i++) {
            if ("controller".equalsIgnoreCase(segments[i])) {
                controllerIdx = i;
                break;
            }
        }
        if (controllerIdx < 1 || controllerIdx == segments.length - 1) {
            return null;
        }
        // app 段：controller 之前的最后一段之前的目录链（app/api/controller → app 取 "api"）
        String app = segments[controllerIdx - 1];
        // 多级控制器：controller/ 之下的目录用 "." 连接（routine/Config → routine.config）
        StringBuilder controller = new StringBuilder();
        for (int i = controllerIdx + 1; i < segments.length - 1; i++) {
            controller.append(segments[i].toLowerCase(Locale.ROOT)).append('.');
        }
        String classFile = segments[segments.length - 1];
        String className = classFile.contains(".")
                ? classFile.substring(0, classFile.lastIndexOf('.')) : classFile;
        controller.append(camelToSnake(className));
        return "/" + app + "/" + controller + "/" + method.trim();
    }

    /** Install → install；TableManager → table_manager。 */
    private static String camelToSnake(String name) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (Character.isUpperCase(c) && i > 0) {
                sb.append('_');
            }
            sb.append(Character.toLowerCase(c));
        }
        return sb.toString();
    }

    // ------------------------------------------------------------------
    // 参数提取
    // ------------------------------------------------------------------

    /** 优先取 request->only([...]) 类取参列表；兜底 $arr['key'] 键名。 */
    static Set<String> extractParams(String sourceEvidence) {
        Set<String> params = new LinkedHashSet<String>();
        if (!StringUtils.hasText(sourceEvidence)) {
            return params;
        }
        String text = sourceEvidence;
        Matcher only = ONLY_CALL_RE.matcher(text);
        while (only.find() && params.size() < MAX_PARAMS) {
            String inner = only.group(1);
            Matcher tokens = Pattern.compile("['\"]([^'\"()]{1,48})['\"]").matcher(inner);
            while (tokens.find() && params.size() < MAX_PARAMS) {
                addParam(params, tokens.group(1));
            }
        }
        if (params.isEmpty()) {
            Matcher keys = BRACKET_KEY_RE.matcher(text);
            while (keys.find() && params.size() < MAX_PARAMS) {
                addParam(params, keys.group(1));
            }
        }
        return params;
    }

    private static void addParam(Set<String> params, String name) {
        String trimmed = name.trim();
        if (!trimmed.isEmpty() && trimmed.length() <= 48) {
            params.add(trimmed);
        }
    }

    // ------------------------------------------------------------------
    // 请求模板
    // ------------------------------------------------------------------

    private static Map<String, Object> request(VulnerabilityDTO v, String path,
                                               Set<String> params, String sinkEvidence) {
        String type = v.getType() != null ? v.getType().trim().toUpperCase(Locale.ROOT) : "";
        Map<String, Object> req = new LinkedHashMap<String, Object>();
        req.put("method", "POST");
        if (path != null) {
            req.put("path", path);
        }
        req.put("contentType", "application/x-www-form-urlencoded");
        Map<String, String> payload = new LinkedHashMap<String, String>();
        for (String p : params) {
            payload.put(p, payloadFor(p, type));
        }
        req.put("params", payload);
        req.put("expected", expectedOf(type, sinkEvidence));
        req.put("curl", curlOf(path, payload));
        return req;
    }

    /** 参数名 + 漏洞类型 → 类型化载荷（字符集限制在 shell 双引号安全范围）。 */
    static String payloadFor(String param, String typeUpper) {
        String p = param.toLowerCase(Locale.ROOT);
        boolean sql = typeUpper.contains("SQL");
        if (sql) {
            // 标识符语境（表名/库名/前缀拼进反引号或 DDL）与值语境用不同突破符
            boolean identifier = p.contains("table") || p.contains("database") || p.contains("db")
                    || p.contains("prefix") || p.contains("field") || p.contains("column")
                    || p.contains("name");
            return identifier ? "poc' OR 1=1-- -" : "poc' OR '1'='1";
        }
        if (typeUpper.contains("COMMAND") || typeUpper.contains("RCE") || typeUpper.contains("OS_COMMAND")
                || typeUpper.contains("CODE_EXEC")) {
            return ";id";
        }
        if (typeUpper.contains("FILE_WRITE") || typeUpper.contains("PATH_TRAVERSAL")
                || typeUpper.contains("FILE_UPLOAD") || typeUpper.contains("FILE_INCLUSION")) {
            boolean contentLike = p.contains("content") || p.contains("data") || p.contains("text")
                    || p.contains("stub") || p.contains("body");
            return contentLike ? "POC_MARKER" : "../../poc/poc.txt";
        }
        if (typeUpper.contains("SSRF")) {
            return "http://127.0.0.1:9/poc-callback";
        }
        if (typeUpper.contains("XSS")) {
            return "<script>alert(1)</script>";
        }
        if (typeUpper.contains("DESERIALIZATION")) {
            return "rO0ABXQAUERvY3VtcG50LXBvYw==";
        }
        return "poc_" + param;
    }

    /** 预期效果：类型语义 + sink 证据摘录。 */
    private static String expectedOf(String typeUpper, String sinkEvidence) {
        String base;
        if (typeUpper.contains("SQL")) {
            base = "注入载荷进入 SQL 拼接；观察响应报错/异常延迟，或库中出现异常对象";
        } else if (typeUpper.contains("COMMAND") || typeUpper.contains("RCE") || typeUpper.contains("OS_COMMAND")
                || typeUpper.contains("CODE_EXEC")) {
            base = "命令注入载荷被执行；观察命令执行回显或出网回调";
        } else if (typeUpper.contains("FILE_WRITE") || typeUpper.contains("PATH_TRAVERSAL")) {
            base = "污点内容/路径落盘；按汇点证据中的目标路径检查文件是否出现注入标记";
        } else if (typeUpper.contains("SSRF")) {
            base = "服务端向载荷地址发起请求；通过回调地址/内网探针确认出网";
        } else if (typeUpper.contains("XSS")) {
            base = "载荷原样进入响应或存储；浏览器侧触发脚本执行";
        } else {
            base = "污点参数到达 sink；结合传播路径证据验证预期效果";
        }
        if (StringUtils.hasText(sinkEvidence)) {
            String clip = sinkEvidence.trim();
            if (clip.length() > 120) {
                clip = clip.substring(0, 120) + "…";
            }
            return base + "。汇点证据：" + clip;
        }
        return base;
    }

    /** 一行 curl（POST 表单；TARGET 占位符由复测者替换；载荷无 " ` $，双引号安全）。 */
    static String curlOf(String path, Map<String, String> payload) {
        StringBuilder sb = new StringBuilder("curl -i -X POST \"http://TARGET");
        if (path != null) {
            sb.append(path);
        }
        sb.append("\"");
        for (Map.Entry<String, String> e : payload.entrySet()) {
            sb.append(" --data-urlencode \"").append(e.getKey()).append('=').append(e.getValue()).append('"');
        }
        return sb.toString();
    }
}
