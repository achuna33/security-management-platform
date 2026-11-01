package com.codeaudit.code_audit_backend.audit.patrol;

import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentToolbox;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 巡检工具面（TODO-191 PR-C）——把浏览器战役里 Agent 自发的人工检索行为工具化：
 * <ul>
 *   <li>{@code search_security_config}：制品内安全配置模式检索（SecurityConfig/拦截器/
 *       过滤器/web.xml security-constraint/安全框架依赖），返回命中文件与行；</li>
 *   <li>{@code read_source_file}：按路径（或类简单名模糊回退）读取制品内源文件。</li>
 * </ul>
 * 工具为 per-entry 闭包构造（捕获归档会话），随批次关闭会话而失效。
 */
final class PatrolArchiveTools {

    /** 安全配置检索模式库（SKILL 化后可由技能包热替换，PR-G）。 */
    private static final List<String> SECURITY_CONFIG_PATTERNS = Arrays.asList(
            "SecurityConfig", "WebSecurityConfigurerAdapter", "EnableWebSecurity",
            "WebMvcConfigurer", "addInterceptor", "HandlerInterceptor",
            "OncePerRequestFilter", "implements Filter", "extends Filter", "@WebFilter",
            "security-constraint", "login-config", "auth-constraint",
            "PreAuthorize", "Secured", "RolesAllowed", "permitAll", "authenticated()",
            "sa-token", "StpUtil.checkPermission", "JwtFilter", "TokenFilter", "AuthFilter",
            "spring-boot-starter-security", "shiro-spring", "jwt");

    private static final int MAX_HITS_PER_PATTERN = 6;
    private static final int MAX_SOURCE_BYTES = 48 * 1024;

    private PatrolArchiveTools() {
    }

    static AgentToolbox.Tool searchSecurityConfig(ProjectArchiveSession session) {
        return new AgentToolbox.Tool() {
            @Override
            public String name() {
                return "search_security_config";
            }

            @Override
            public String description() {
                return "在项目制品内检索安全配置与鉴权控制证据（SecurityConfig/拦截器/过滤器/"
                        + "web.xml security-constraint/安全框架依赖/@PreAuthorize 等）。"
                        + "可选参数 query：聚焦检索词（为空时检索全部内置模式）。"
                        + "返回命中文件#行号与代码行——用于回答「该项目的鉴权发生在哪一层」。";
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
                List<String> tokens = new ArrayList<String>(SECURITY_CONFIG_PATTERNS);
                Object query = args != null ? args.get("query") : null;
                if (query != null && !String.valueOf(query).trim().isEmpty()) {
                    tokens = new ArrayList<String>(Arrays.asList(String.valueOf(query).trim()));
                }
                Map<String, List<ProjectArchiveSession.GrepHit>> hits;
                try {
                    hits = session.grepSourceLinesMulti(tokens, MAX_HITS_PER_PATTERN);
                } catch (Exception e) {
                    return "检索失败: " + e.getMessage();
                }
                if (hits.isEmpty()) {
                    return "未命中任何安全配置模式（NOT_FOUND 证据：全库无内置模式命中）。";
                }
                StringBuilder sb = new StringBuilder();
                int total = 0;
                for (Map.Entry<String, List<ProjectArchiveSession.GrepHit>> e : hits.entrySet()) {
                    if (e.getValue().isEmpty()) {
                        continue;
                    }
                    sb.append("【").append(e.getKey()).append("】");
                    for (ProjectArchiveSession.GrepHit hit : e.getValue()) {
                        if (total++ > 60) {
                            sb.append("\n…（命中过多截断）");
                            return sb.toString();
                        }
                        sb.append("\n  ").append(hit.getEntryPath()).append("#L").append(hit.getLineNo())
                                .append(": ").append(trimLine(hit.getLine()));
                    }
                    sb.append('\n');
                }
                if (total == 0) {
                    return "未命中任何安全配置模式（NOT_FOUND 证据：全库无内置模式命中）。";
                }
                return sb.toString();
            }
        };
    }

    static AgentToolbox.Tool readSourceFile(ProjectArchiveSession session) {
        return new AgentToolbox.Tool() {
            @Override
            public String name() {
                return "read_source_file";
            }

            @Override
            public String description() {
                return "读取项目制品内源文件。参数 path：zip 内文件路径（如 src/main/java/Foo.java），"
                        + "或类简单名（如 Foo——唯一命中时回传整类源码）。";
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
                if (hint.contains("/") || hint.contains(".")) {
                    String text = session.readEntryText(hint, MAX_SOURCE_BYTES);
                    if (text != null) {
                        return "【" + hint + "】\n" + text;
                    }
                }
                // 类简单名模糊回退（唯一命中整类）
                List<String> candidates;
                try {
                    candidates = session.fuzzyFindClassSourceEntries(simpleNameOf(hint), 5);
                } catch (Exception e) {
                    candidates = new ArrayList<String>();
                }
                if (candidates.size() == 1) {
                    String text = session.readEntryText(candidates.get(0), MAX_SOURCE_BYTES);
                    return text != null ? "【" + candidates.get(0) + "】\n" + text
                            : "找到条目但读取失败: " + candidates.get(0);
                }
                if (candidates.size() > 1) {
                    return "多命中，请用完整路径：\n" + candidates;
                }
                return "未找到: " + hint;
            }
        };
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
