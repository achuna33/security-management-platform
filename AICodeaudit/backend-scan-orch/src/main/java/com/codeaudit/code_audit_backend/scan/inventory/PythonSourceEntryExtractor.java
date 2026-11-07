package com.codeaudit.code_audit_backend.scan.inventory;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Python 源入口近似提取器（各语言 Web 输入源判定调研 §10-4）——装饰器路由
 * （{@code @app.route('/p')} / {@code @router.get('/p')} 族）与 Django
 * {@code path('x/<int:id>', views.fn)} 注册两类形态。
 *
 * <p>logicalId 对齐 python worker 的 logical_id 形态（{@code python:<rel>#<fn>}），
 * 保证与 worker findings 的跨流合并键同键；框架标签按装饰器对象名猜（app/flask →
 * flask，router/api → fastapi，与 worker 的 framework_hints 同口径）。文本级近似
 * （与 Node/Go 提取器同级语义）：装饰器与 def 之间允许空行/其他装饰器（最多 3 行）。</p>
 */
public final class PythonSourceEntryExtractor {

    private PythonSourceEntryExtractor() {
    }

    /** 装饰器路由：@obj.route('/p') / @obj.get('/p')——捕获 1=对象 2=动词 3=路径。 */
    private static final Pattern DECORATOR_ROUTE = Pattern.compile(
            "@(\\w+)\\.(route|get|post|put|delete|patch|head|options)\\s*\\(\\s*['\"]([^'\"]+)['\"]");

    /** Flask methods=['POST'] 显式动词（取首个，GET/HEAD 语义上仍按 GET 展示，与 worker 同口径）。 */
    private static final Pattern METHODS_KW = Pattern.compile(
            "methods\\s*=\\s*\\[\\s*['\"](\\w+)['\"]");

    /**
     * Django 注册：path('x/&lt;int:id&gt;', views.fn) / re_path(r'^x$', views.fn)——捕获 1=视图函数名。
     * 2026-11-05 修复：①允许字符串前缀（r/b/f/u，re_path 规范形态 r'^…$' 此前永不匹配→入口漏采）；
     * ②include('app.urls') / admin.site.urls 是子路由挂载非视图，调用侧按名排除。
     */
    private static final Pattern DJANGO_PATH = Pattern.compile(
            "\\b(?:re_)?path\\s*\\(\\s*[rRbBuUfF]{0,2}['\"][^'\"]*['\"]\\s*,\\s*(?:[\\w.]+\\.)?(\\w+)");

    /** 子路由挂载形态的第二实参名（include / admin.site.urls 的尾段）——非视图函数，跳过。 */
    private static final java.util.Set<String> NON_VIEW_SECOND_ARGS = new java.util.HashSet<>(
            java.util.Arrays.asList("include", "urls"));

    /** def 声明（含 async）。 */
    private static final Pattern FUNC_DEF = Pattern.compile(
            "^\\s*(?:async\\s+)?def\\s+(\\w+)\\s*\\(");

    /** 路由模板 ID 变量：&lt;int:id&gt; / &lt;uid&gt; / {item_id}。 */
    private static final Pattern PATH_ID_VAR = Pattern.compile(
            "<\\w*:?(\\w*[iI]d|uid)>|\\{(\\w*[iI]d|uid)\\}");

    private static final Pattern WRITE_NAME = Pattern.compile(
            "^(?i).*(save|update|delete|remove|create|add|insert|submit|modify|edit).*");

    public static List<EntryRecord> extract(String source, String filePath) {
        List<EntryRecord> records = new ArrayList<EntryRecord>();
        if (source == null || source.trim().isEmpty()) {
            return records;
        }
        String[] lines = source.split("\\r?\\n", -1);
        for (int i = 0; i < lines.length; i++) {
            Matcher deco = DECORATOR_ROUTE.matcher(lines[i]);
            if (deco.find()) {
                String fn = findFollowingFunc(lines, i);
                if (fn == null) {
                    continue;
                }
                String verb = deco.group(2);
                String method = "route".equals(verb) ? "GET" : verb.toUpperCase(Locale.ROOT);
                if ("route".equals(verb)) {
                    Matcher kw = METHODS_KW.matcher(lines[i]);
                    if (kw.find() && !"GET".equalsIgnoreCase(kw.group(1))
                            && !"HEAD".equalsIgnoreCase(kw.group(1))) {
                        method = kw.group(1).toUpperCase(Locale.ROOT);
                    }
                }
                String owner = deco.group(1);
                String framework = owner.contains("router") || owner.contains("api")
                        ? "fastapi" : "flask";
                records.add(build(framework, method, deco.group(3), fn, filePath, i + 1, lines));
                continue;
            }
            Matcher django = DJANGO_PATH.matcher(lines[i]);
            if (django.find() && !NON_VIEW_SECOND_ARGS.contains(django.group(1))) {
                records.add(build("django", "ANY", null, django.group(1), filePath, i + 1, lines));
            }
        }
        return records;
    }

    /** 装饰器行之后 3 行内找 def 声明（允许空行与其他装饰器间隔）。 */
    private static String findFollowingFunc(String[] lines, int decoLine) {
        for (int j = decoLine; j <= Math.min(decoLine + 3, lines.length - 1); j++) {
            Matcher def = FUNC_DEF.matcher(lines[j]);
            if (def.find()) {
                return def.group(1);
            }
        }
        return null;
    }

    private static EntryRecord build(String framework, String method, String route,
                                     String fn, String filePath, int line, String[] lines) {
        EntryRecord record = new EntryRecord();
        record.setFramework(framework);
        record.setEntryKind(EntryRecord.EntryKind.ANNOTATION_ROUTE);
        record.setHttpMethod(method);
        record.setRoute(route);
        record.setMethodName(fn);
        record.setFilePath(filePath);
        record.setLine(line);
        // 与 python worker logical_id 同形态（python:<rel>#<fn>）——跨流合并键对齐
        record.setLogicalId("python:" + filePath + "#" + fn);
        fillProfile(record, fn, route, lines, line - 1);
        record.setPriorityScore(score(record));
        return record;
    }

    private static void fillProfile(EntryRecord record, String fn, String route,
                                    String[] lines, int declLine) {
        EntryRecord.ParamProfile profile = record.getParamProfile();
        String lowerFn = fn != null ? fn.toLowerCase(Locale.ROOT) : "";
        String lowerRoute = route != null ? route.toLowerCase(Locale.ROOT) : "";
        profile.setAdminFlavored(lowerFn.contains("admin") || lowerFn.contains("manage")
                || lowerFn.contains("console") || lowerRoute.contains("admin")
                || lowerRoute.contains("manage"));
        profile.setWriteOperation(WRITE_NAME.matcher(lowerFn).matches()
                || lowerFn.contains("auth") || lowerFn.contains("login"));
        if (route != null && PATH_ID_VAR.matcher(route).find()) {
            profile.setTakesExternalId(true);
        }
        int end = Math.min(lines.length, declLine + 20);
        for (int i = declLine; i < end; i++) {
            String line = lines[i].toLowerCase(Locale.ROOT);
            if (line.matches(".*(?:args|values|form|query_params|query|data|json).*['\"](?:\\w*id|uid)['\"].*")) {
                profile.setTakesExternalId(true);
            }
            if (line.contains("role") || line.contains("isadmin") || line.contains("permission")) {
                profile.setTakesRoleParam(true);
            }
        }
    }

    private static int score(EntryRecord record) {
        EntryRecord.ParamProfile p = record.getParamProfile();
        return 1
                + (p.isAdminFlavored() ? 4 : 0)
                + (p.isTakesExternalId() ? 3 : 0)
                + (p.isTakesRoleParam() ? 3 : 0)
                + (p.isWriteOperation() ? 2 : 0);
    }
}
