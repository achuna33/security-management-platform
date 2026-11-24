package com.codeaudit.code_audit_backend.audit.ai.agentloop.tools;

import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentToolbox;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

/**
 * 制品归档检索工具（TODO-191 PR-C 原生实现，TODO-212/PR-A 迁移双宿主）——
 * 巡检轨道（EntryPatrolOrchestrator/EntryPatrolDeepAuditService）与主轨道
 * 控制范式缺陷（NativeAgentRuntime 条件装配）共用同一实现：
 * <ul>
 *   <li>{@code search_security_config}：制品内安全配置模式检索（SecurityConfig/拦截器/
 *       过滤器/web.xml security-constraint/安全框架依赖），返回命中文件与行；
 *       模式库双层（内置默认 + 项目级增量，{@link SecurityConfigPatternLibrary}）；
 *       注册类模式（addInterceptor/@WebFilter…）命中即鉴权注册事实，豁免全局截断；</li>
 *   <li>{@code read_source_file}：按路径（或类简单名模糊回退）读取制品内源文件。</li>
 * </ul>
 * 工具为 per-run 闭包构造（捕获归档会话），随归档会话关闭而失效——不得注册进共享
 * Spring Bean 工具箱，须经 {@code scopedView} 派生视图挂载（见 ControlParadigmToolboxFactory）。
 */
public final class ArchiveSearchTools {

    private static final int MAX_HITS_PER_PATTERN = 6;
    /** 非注册类模式的全局命中预算（注册类豁免——见 SecurityConfigPatternLibrary.Registration）。 */
    private static final int MAX_TOTAL_HITS = 60;
    private static final int MAX_SOURCE_BYTES = 48 * 1024;

    private ArchiveSearchTools() {
    }

    /** 兼容重载：内置默认模式库（等价 2026-10-30 行为 + PR-B 补充条目）。 */
    public static AgentToolbox.Tool searchSecurityConfig(ProjectArchiveSession session) {
        return searchSecurityConfig(session, SecurityConfigPatternLibrary.builtin());
    }

    /**
     * TODO-212/PR-B（TODO-214）：带模式库构造——双层（内置 + 项目级增量）由调用方装配。
     */
    public static AgentToolbox.Tool searchSecurityConfig(ProjectArchiveSession session,
                                                          SecurityConfigPatternLibrary library) {
        final SecurityConfigPatternLibrary effective =
                library != null ? library : SecurityConfigPatternLibrary.builtin();
        return new AgentToolbox.Tool() {
            @Override
            public String name() {
                return "search_security_config";
            }

            @Override
            public String description() {
                return "在项目制品内检索安全配置与鉴权控制证据（SecurityConfig/拦截器/过滤器/"
                        + "web.xml security-constraint/安全框架依赖/@PreAuthorize 等）。"
                        + "可选参数 query：聚焦检索词（为空时检索全部内置模式；正则条目不参与聚焦）。"
                        + "返回命中文件#行号与代码行——用于回答「该项目的鉴权发生在哪一层」。"
                        + "（模式库版本 " + effective.version() + "）";
            }

            @Override
            public JSONObject parametersSchema() {
                JSONObject schema = new JSONObject();
                schema.put("type", "object");
                JSONObject properties = new JSONObject();
                JSONObject query = new JSONObject();
                query.put("type", "string");
                query.put("description", "聚焦检索词（可选，如 interceptor、web.xml）");
                properties.put("query", query);
                schema.put("properties", properties);
                return schema;
            }

            @Override
            public String execute(Map<String, Object> args) {
                if (!session.isZipReady()) {
                    return "制品归档不可用（非 zip 形态），无法检索——请按「证据不足」处理。";
                }
                // 聚焦检索：模型点名单模式时只跑该模式（正则条目不参与聚焦——文本口径）
                List<String> tokens;
                Object query = args != null ? args.get("query") : null;
                boolean focused = query != null && !String.valueOf(query).trim().isEmpty();
                if (focused) {
                    tokens = new ArrayList<String>(Arrays.asList(String.valueOf(query).trim()));
                } else {
                    tokens = effective.substringPatterns();
                }
                Map<String, List<ProjectArchiveSession.GrepHit>> hits;
                try {
                    // TODO-227 / W2：配置可发现开关开启时扫描面并入配置类条目（yml/properties/xml）
                    hits = session.grepSourceLinesMulti(tokens, MAX_HITS_PER_PATTERN,
                            ProjectArchiveSession.isConfigDiscoveryEnabled());
                } catch (Exception e) {
                    return "检索失败: " + e.getMessage();
                }
                // 正则条目通道（聚焦模式下跳过——墙钟帽内单次 zip 遍历）
                List<java.util.regex.Pattern> regexPatterns = effective.compiledRegexPatterns();
                boolean regexTruncated = false;
                if (!regexPatterns.isEmpty() && !focused) {
                    try {
                        Map<String, List<ProjectArchiveSession.GrepHit>> regexHits =
                                session.grepSourceLinesRegex(regexPatterns, MAX_HITS_PER_PATTERN,
                                        System.currentTimeMillis()
                                                + SecurityConfigPatternLibrary.REGEX_SCAN_DEADLINE_MILLIS,
                                        ProjectArchiveSession.isConfigDiscoveryEnabled());
                        for (Map.Entry<String, List<ProjectArchiveSession.GrepHit>> e
                                : regexHits.entrySet()) {
                            if (!e.getValue().isEmpty()) {
                                hits.put(e.getKey() + "（regex）", e.getValue());
                            }
                        }
                    } catch (Exception e) {
                        regexTruncated = true;
                    }
                }
                if (hits.isEmpty()) {
                    return notFoundEvidence(effective);
                }
                // 发射次序：注册类块全量在前（截断豁免），其余按库序受全局预算约束
                StringBuilder sb = new StringBuilder();
                int total = 0;
                boolean budgetExhausted = false;
                for (Map.Entry<String, List<ProjectArchiveSession.GrepHit>> e : hits.entrySet()) {
                    if (e.getValue().isEmpty()) {
                        continue;
                    }
                    String blockKey = stripRegexTag(e.getKey());
                    boolean registration = !focused && effective.isRegistrationKind(blockKey);
                    sb.append("【").append(e.getKey()).append(registration ? "（注册类）" : "").append("】");
                    for (ProjectArchiveSession.GrepHit hit : e.getValue()) {
                        if (!registration && total >= MAX_TOTAL_HITS) {
                            budgetExhausted = true;
                            break;
                        }
                        total++;
                        sb.append("\n  ").append(hit.getEntryPath()).append("#L").append(hit.getLineNo())
                                .append(": ").append(trimLine(hit.getLine()));
                    }
                    sb.append('\n');
                    if (budgetExhausted) {
                        break;
                    }
                }
                if (total == 0) {
                    return notFoundEvidence(effective);
                }
                if (budgetExhausted) {
                    sb.append("…（非注册类命中已达全局预算 ").append(MAX_TOTAL_HITS)
                            .append(" 截断；注册类已全量列出——可换更精确 query 聚焦）\n");
                }
                if (regexTruncated) {
                    sb.append("…（正则条目扫描异常，本次结果未含正则命中）\n");
                }
                return sb.toString();
            }
        };
    }

    public static AgentToolbox.Tool readSourceFile(ProjectArchiveSession session) {
        return new AgentToolbox.Tool() {
            @Override
            public String name() {
                return "read_source_file";
            }

            @Override
            public String description() {
                return "读取制品内源码并返回来源摘要、实际范围与交付回执。path 为精确归档路径或唯一类简单名；"
                        + "可指定 startLine/startColumn/endLine/maxChars，行列从1开始，列按UTF-16字符计。"
                        + "有 nextLine/nextColumn 时用其续读；WINDOW 或 truncated 不表示完整方法。"
                        + "可指定 methodName 与可选 anchorLine；Java 本地解析，其余受支持语言仅使用快照绑定的 AST 边界。"
                        + "边界缺失、歧义或哈希不匹配时不返回完整方法证明。";
            }

            @Override
            public JSONObject parametersSchema() {
                JSONObject schema = new JSONObject();
                schema.put("type", "object");
                JSONObject properties = new JSONObject();
                JSONObject path = new JSONObject();
                path.put("type", "string");
                path.put("description", "文件路径或类简单名");
                properties.put("path", path);
                JSONObject methodName = new JSONObject();
                methodName.put("type", "string");
                properties.put("methodName", methodName);
                for (String name : Arrays.asList("startLine", "startColumn", "endLine", "maxChars", "anchorLine")) {
                    JSONObject number = new JSONObject();
                    number.put("type", "integer");
                    number.put("minimum", 1);
                    properties.put(name, number);
                }
                schema.put("properties", properties);
                schema.put("required", new JSONArray(Arrays.asList("path")));
                return schema;
            }

            @Override
            public String execute(Map<String, Object> args) {
                Object pathArg = args != null ? args.get("path") : null;
                if (pathArg == null || String.valueOf(pathArg).trim().isEmpty()) {
                    return "参数 path 必填";
                }
                String hint = String.valueOf(pathArg).trim();
                int startLine = positiveInt(args, "startLine", 1);
                int startColumn = positiveInt(args, "startColumn", 1);
                int endLine = positiveInt(args, "endLine", Integer.MAX_VALUE);
                int maxChars = positiveInt(args, "maxChars", 12000);
                String method = args != null && args.get("methodName") instanceof String
                        ? (String) args.get("methodName") : null;
                Integer anchor = args != null && args.containsKey("anchorLine")
                        ? positiveInt(args, "anchorLine", 1) : null;
                if (hint.contains("/") || hint.contains(".")) {
                    if (method != null) {
                        return JSONObject.toJSONString(session.readEntryMethod(hint, method, anchor, maxChars));
                    }
                    return JSONObject.toJSONString(session.readEntryRange(
                            hint, startLine, startColumn, endLine, maxChars));
                }
                // 类简单名模糊回退（唯一命中整类）
                List<String> candidates;
                try {
                    candidates = session.fuzzyFindClassSourceEntries(simpleNameOf(hint), 5);
                } catch (Exception e) {
                    candidates = new ArrayList<String>();
                }
                if (candidates.size() == 1) {
                    if (method != null) {
                        return JSONObject.toJSONString(session.readEntryMethod(candidates.get(0), method, anchor, maxChars));
                    }
                    return JSONObject.toJSONString(session.readEntryRange(
                            candidates.get(0), startLine, startColumn, endLine, maxChars));
                }
                if (candidates.size() > 1) {
                    return "多命中，请用完整路径：\n" + candidates;
                }
                return "未找到: " + hint;
            }
        };
    }

    public static AgentToolbox.Tool discoverSource(ProjectArchiveSession session) {
        return new AgentToolbox.Tool() {
            @Override
            public String name() {
                return "discover_source";
            }

            @Override
            public String description() {
                return "按归档内路径子串查找源码或配置，返回精确路径；query 可为空，offset/limit 分页。"
                        + "inventoryLimited 表示超过扫描清单上限，不能据此断言其他文件不存在。";
            }

            @Override
            public JSONObject parametersSchema() {
                JSONObject schema = new JSONObject();
                schema.put("type", "object");
                JSONObject properties = new JSONObject();
                JSONObject query = new JSONObject();
                query.put("type", "string");
                properties.put("query", query);
                for (String key : Arrays.asList("offset", "limit")) {
                    JSONObject number = new JSONObject();
                    number.put("type", "integer");
                    number.put("minimum", "offset".equals(key) ? 0 : 1);
                    properties.put(key, number);
                }
                schema.put("properties", properties);
                return schema;
            }

            @Override
            public String execute(Map<String, Object> args) {
                JSONObject result = new JSONObject();
                result.put("artifactRef", session.getFileUuid());
                if (!session.isZipReady()) {
                    result.put("resolution", "ERROR");
                    result.put("reasonCode", "ARCHIVE_UNAVAILABLE");
                    return result.toJSONString();
                }
                String query = args != null && args.get("query") != null ? String.valueOf(args.get("query")) : "";
                int offset = args == null || args.get("offset") == null ? 0
                        : Integer.parseInt(String.valueOf(args.get("offset")));
                int limit = Math.min(100, positiveInt(args, "limit", 30));
                if (offset < 0 || offset > 20000) {
                    throw new IllegalArgumentException("INVALID_OFFSET");
                }
                // TODO-227 / W2：清单来源随配置可发现开关并入配置类条目（开关关闭=源码口径不变）
                List<String> inventory = session.listSearchableTextEntryPaths(20001);
                boolean limited = inventory.size() > 20000;
                List<String> matches = new ArrayList<String>();
                for (String path : inventory.subList(0, Math.min(20000, inventory.size()))) {
                    if (path.contains(query)) {
                        matches.add(path);
                    }
                }
                java.util.Collections.sort(matches);
                int from = Math.min(offset, matches.size());
                int to = Math.min(from + limit, matches.size());
                result.put("resolution", "FOUND");
                result.put("paths", matches.subList(from, to));
                result.put("matchedInInventory", matches.size());
                result.put("inventoryLimited", limited);
                result.put("hasMore", to < matches.size());
                result.put("nextOffset", to < matches.size() ? to : null);
                return result.toJSONString();
            }
        };
    }

    private static int positiveInt(Map<String, Object> args, String key, int defaultValue) {
        Object value = args != null ? args.get(key) : null;
        if (value == null) {
            return defaultValue;
        }
        try {
            int number = Integer.parseInt(String.valueOf(value));
            if (number > 0) {
                return number;
            }
        } catch (NumberFormatException ignored) {
        }
        throw new IllegalArgumentException("INVALID_RANGE: " + key);
    }

    /** 通用 grep 单次命中上限与扫描墙钟（大制品防久占 zip 锁）。 */
    private static final int MAX_GREP_SOURCE_HITS = 50;
    private static final long GREP_SOURCE_DEADLINE_MILLIS = 15000L;

    /**
     * 制品源码通用正则检索（已知漏洞指纹定位用）——与 {@code search_security_config}
     * 的模式库检索互补：模式库面向鉴权形态，本工具面向任意漏洞指纹（如 XPath 求值/
     * jxpath/PropertyName/eval 调用链）。per-run 闭包构造（捕获归档会话），同
     * {@link #searchSecurityConfig} 的挂载纪律。
     */
    public static AgentToolbox.Tool grepSource(ProjectArchiveSession session) {
        return new AgentToolbox.Tool() {
            @Override
            public String name() {
                return "grep_source";
            }

            @Override
            public String description() {
                return "在项目制品源码内做通用正则检索（区分大小写）。参数 pattern 必填"
                        + "（Java 正则，如 jxpath|XPath\\.|compile\\(.*X?Path）；可选"
                        + " path_contains：文件路径子串过滤（如 src/main/java/org/geoserver）。"
                        + "返回 file#L行号: 代码行——用于已知漏洞指纹/危险 API 调用的源码定位。";
            }

            @Override
            public JSONObject parametersSchema() {
                JSONObject schema = new JSONObject();
                schema.put("type", "object");
                JSONObject properties = new JSONObject();
                JSONObject pattern = new JSONObject();
                pattern.put("type", "string");
                pattern.put("description", "Java 正则表达式");
                properties.put("pattern", pattern);
                JSONObject pathContains = new JSONObject();
                pathContains.put("type", "string");
                pathContains.put("description", "文件路径子串过滤（可选）");
                properties.put("path_contains", pathContains);
                schema.put("properties", properties);
                schema.put("required", new JSONArray(Arrays.asList("pattern")));
                return schema;
            }

            @Override
            public String execute(Map<String, Object> args) {
                if (!session.isZipReady()) {
                    return "制品归档不可用（非 zip 形态），无法检索——请按「证据不足」处理。";
                }
                Object patternArg = args != null ? args.get("pattern") : null;
                if (patternArg == null || String.valueOf(patternArg).trim().isEmpty()) {
                    return "参数 pattern 必填";
                }
                java.util.regex.Pattern pattern;
                try {
                    pattern = java.util.regex.Pattern.compile(String.valueOf(patternArg).trim());
                } catch (Exception e) {
                    return "正则无效: " + e.getMessage();
                }
                String pathContains = args.get("path_contains") != null
                        ? String.valueOf(args.get("path_contains")).trim() : null;
                Map<String, List<ProjectArchiveSession.GrepHit>> hits;
                try {
                    hits = session.grepSourceLinesRegex(
                            java.util.Collections.singletonList(pattern),
                            MAX_GREP_SOURCE_HITS,
                            System.currentTimeMillis() + GREP_SOURCE_DEADLINE_MILLIS,
                            ProjectArchiveSession.isConfigDiscoveryEnabled());
                } catch (Exception e) {
                    return "检索失败: " + e.getMessage();
                }
                List<ProjectArchiveSession.GrepHit> list = hits.get(pattern.pattern());
                if (list == null) {
                    list = java.util.Collections.emptyList();
                }
                int rendered = 0;
                StringBuilder sb = new StringBuilder();
                for (ProjectArchiveSession.GrepHit hit : list) {
                    if (pathContains != null && !pathContains.isEmpty()
                            && (hit.getEntryPath() == null || !hit.getEntryPath().contains(pathContains))) {
                        continue;
                    }
                    if (rendered++ >= MAX_GREP_SOURCE_HITS) {
                        sb.append("…（命中已达 ").append(MAX_GREP_SOURCE_HITS).append(" 条上限截断——"
                                + "可加 path_contains 收窄）\n");
                        break;
                    }
                    sb.append(hit.getEntryPath()).append("#L").append(hit.getLineNo())
                            .append(": ").append(trimLine(hit.getLine())).append('\n');
                }
                if (rendered == 0) {
                    return "无命中（pattern=" + pattern.pattern()
                            + (pathContains != null ? ", path_contains=" + pathContains : "") + "）";
                }
                return sb.toString();
            }
        };
    }

    /** NOT_FOUND 证据统一形态：附模式库版本，可追溯「查无记录」是哪个版本的库没命中。 */
    private static String notFoundEvidence(SecurityConfigPatternLibrary library) {
        return "未命中任何安全配置模式（NOT_FOUND 证据：全库无内置模式命中；模式库版本 "
                + library.version() + "）。";
    }

    /** 块键还原：去掉正则通道追加的「（regex）」尾标，供注册类判定取原始模式文本。 */
    private static String stripRegexTag(String blockKey) {
        return blockKey != null && blockKey.endsWith("（regex）")
                ? blockKey.substring(0, blockKey.length() - "（regex）".length())
                : blockKey;
    }

    private static String simpleNameOf(String hint) {
        String name = hint;
        int slash = Math.max(name.lastIndexOf('/'), name.lastIndexOf('\\'));
        if (slash >= 0) {
            name = name.substring(slash + 1);
        }
        int dot = name.indexOf('.');
        if (dot > 0) {
            name = name.substring(0, dot);
        }
        return name;
    }

    private static String trimLine(String line) {
        if (line == null) {
            return "";
        }
        String trimmed = line.trim();
        return trimmed.length() > 200 ? trimmed.substring(0, 200) + "…" : trimmed;
    }
}
