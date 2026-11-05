package com.codeaudit.code_audit_backend.scan.inventory;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * PHP 源入口近似提取器（各语言 Web 输入源判定调研 §10-4）——两类形态：
 *
 * <ol>
 *   <li>路由定义文件（Laravel/ThinkPHP facade 同形）：
 *       {@code Route::get('path', 'Controller@action')}——真实路由，含闭包形态跳过；</li>
 *   <li>ThinkPHP 控制器约定路由：文件路径含 {@code controller} 段且非 Laravel
 *       {@code Http/Controllers} 布局时，{@code class XxxController} 的 public
 *       方法按 {@code /snake(controller)/action} 约定路由提取（ThinkPHP 默认路由
 *       语义；Laravel 控制器方法无显式路由不可达，不做约定提取——避免清单噪声）。</li>
 * </ol>
 *
 * <p>logicalId 取 PHP worker facts.routes 的 {@code 短类名@方法} 形态（与
 * FactsRouteEntryNormalizer 的 PHP 消费口径一致）。文本级近似（与 Node/Go 提取器
 * 同级语义）：类体范围按大括号深度粗切，不解析语法树。</p>
 */
public final class PHPSourceEntryExtractor {

    private PHPSourceEntryExtractor() {
    }

    /** Route::verb('path', 'Ctrl@act')：handler 形态含 / 与 \ 分隔（index/Index@hello、app\..\Ctrl@act）。 */
    private static final Pattern ROUTE_DEF = Pattern.compile(
            "\\bRoute\\s*::\\s*(get|post|put|delete|patch|options|head|any)\\s*\\(\\s*['\"]([^'\"]*)['\"]\\s*,\\s*['\"]([\\w\\\\/]+@\\w+)['\"]");

    /** class XxxController 声明（ThinkPHP 约定提取的前提）。 */
    private static final Pattern CLASS_DECL = Pattern.compile(
            "^\\s*(?:abstract\\s+)?class\\s+(\\w+)");

    /** public function name( —— 下划线开头（__construct/_initialize 等生命周期）跳过。 */
    private static final Pattern PUBLIC_FUNC = Pattern.compile(
            "^\\s*public\\s+(?:static\\s+)?function\\s+(_?\\w+)\\s*\\(");

    private static final Pattern WRITE_NAME = Pattern.compile(
            "^(?i).*(save|update|delete|remove|create|add|insert|submit|modify|edit).*");

    public static List<EntryRecord> extract(String source, String filePath) {
        List<EntryRecord> records = new ArrayList<EntryRecord>();
        if (source == null || source.trim().isEmpty()) {
            return records;
        }
        String[] lines = source.split("\\r?\\n", -1);
        for (int i = 0; i < lines.length; i++) {
            Matcher def = ROUTE_DEF.matcher(lines[i]);
            if (def.find()) {
                String handler = def.group(3);
                String className = shortClassName(handler);
                String methodName = handler.substring(handler.lastIndexOf('@') + 1);
                String route = def.group(2);
                records.add(build("php", def.group(1).toUpperCase(Locale.ROOT),
                        route.isEmpty() ? null : route, className, methodName, filePath, i + 1, lines));
                continue;
            }
            if (thinkphpConventionApplies(filePath, lines, i)) {
                Matcher cls = CLASS_DECL.matcher(lines[i]);
                if (cls.find()) {
                    extractControllerMethods(source, lines, i, cls.group(1), filePath, records);
                }
            }
        }
        return records;
    }

    /** ThinkPHP 约定前提：路径含 controller 段、非 Laravel Http/Controllers 布局、类名以 Controller 结尾。 */
    private static boolean thinkphpConventionApplies(String filePath, String[] lines, int line) {
        String lowerPath = filePath != null ? filePath.toLowerCase(Locale.ROOT) : "";
        if (!lowerPath.contains("controller") || lowerPath.contains("http/controllers")) {
            return false;
        }
        Matcher cls = CLASS_DECL.matcher(lines[line]);
        return cls.find() && cls.group(1).endsWith("Controller");
    }

    /** 类体（大括号深度归零）内的 public 方法 → /snake(controller)/action 约定路由。 */
    private static void extractControllerMethods(String source, String[] lines, int classLine,
                                                 String className, String filePath,
                                                 List<EntryRecord> records) {
        int depth = 0;
        boolean entered = false;
        for (int j = classLine; j < lines.length; j++) {
            for (char c : lines[j].toCharArray()) {
                if (c == '{') {
                    depth++;
                    entered = true;
                } else if (c == '}') {
                    depth--;
                }
            }
            if (entered && depth <= 0) {
                return;
            }
            Matcher fn = PUBLIC_FUNC.matcher(lines[j]);
            if (j > classLine && fn.find()) {
                String methodName = fn.group(1);
                if (methodName.startsWith("_")) {
                    continue;
                }
                String base = className.endsWith("Controller")
                        ? className.substring(0, className.length() - "Controller".length()) : className;
                String route = "/" + snake(base) + "/" + methodName;
                records.add(build("thinkphp", "ANY", route, className, methodName, filePath, j + 1, lines));
            }
        }
    }

    private static EntryRecord build(String framework, String method, String route,
                                     String className, String methodName,
                                     String filePath, int line, String[] lines) {
        EntryRecord record = new EntryRecord();
        record.setFramework(framework);
        record.setEntryKind(EntryRecord.EntryKind.ANNOTATION_ROUTE);
        record.setHttpMethod(method);
        record.setRoute(route);
        record.setClassName(className);
        record.setMethodName(methodName);
        record.setFilePath(filePath);
        record.setLine(line);
        // PHP worker facts.routes 的 handlerLogicalId 形态：短类名@方法
        record.setLogicalId(className + "@" + methodName);
        fillProfile(record, className, methodName, route, lines, line - 1);
        record.setPriorityScore(score(record));
        return record;
    }

    private static void fillProfile(EntryRecord record, String className, String methodName,
                                    String route, String[] lines, int declLine) {
        EntryRecord.ParamProfile profile = record.getParamProfile();
        String lowerName = (className + " " + methodName).toLowerCase(Locale.ROOT);
        String lowerRoute = route != null ? route.toLowerCase(Locale.ROOT) : "";
        profile.setAdminFlavored(lowerName.contains("admin") || lowerName.contains("manage")
                || lowerName.contains("console") || lowerRoute.contains("admin")
                || lowerRoute.contains("manage"));
        profile.setWriteOperation(WRITE_NAME.matcher(methodName.toLowerCase(Locale.ROOT)).matches()
                || lowerName.contains("auth") || lowerName.contains("login"));
        int end = Math.min(lines.length, declLine + 20);
        for (int i = declLine; i < end; i++) {
            String line = lines[i].toLowerCase(Locale.ROOT);
            if (line.matches(".*(?:input|param|get|post|request)\\s*\\(\\s*['\"](?:\\w*id|uid)['\"].*")) {
                profile.setTakesExternalId(true);
            }
            if (line.contains("'role'") || line.contains("\"role\"")
                    || line.contains("isadmin") || line.contains("permission")) {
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

    /** app\\controller\\Index@hello / Index@hello → Index。 */
    private static String shortClassName(String handler) {
        int at = handler.lastIndexOf('@');
        String cls = at >= 0 ? handler.substring(0, at) : handler;
        int slash = Math.max(cls.lastIndexOf('\\'), cls.lastIndexOf('/'));
        return slash >= 0 ? cls.substring(slash + 1) : cls;
    }

    /**驼峰 → 下划线（ThinkPHP 默认路由的控制器段形态：UserCenter → user_center）。 */
    private static String snake(String name) {
        StringBuilder sb = new StringBuilder();
        for (char c : name.toCharArray()) {
            if (Character.isUpperCase(c) && sb.length() > 0) {
                sb.append('_');
            }
            sb.append(Character.toLowerCase(c));
        }
        return sb.toString();
    }
}
