package com.codeaudit.code_audit_backend.scan.inventory;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * PHP 源入口近似提取器（各语言 Web 输入源判定调研 §10-4；2026-11-17 round2 漏检修复扩容）——五类形态：
 *
 * <ol>
 *   <li>路由定义文件（Laravel/ThinkPHP facade 同形）：
 *       {@code Route::get('path', 'Controller@action')}——真实路由，含闭包形态跳过；</li>
 *   <li>ThinkPHP 控制器约定路由：路径含 {@code controller} <b>路径段</b>（大小写不敏感，
 *       非 Laravel {@code Http/Controllers} 布局）时，控制器类的 public 方法按
 *       {@code /snake(controller)/action} 约定路由提取。TP5 不要求类名 Controller 后缀
 *       （{@code class QrCode extends Common} 合法）——后缀要求放开，改以路径段判据 +
 *       排除基类名 "Controller" 本身（round2 修复：ShopXO 应用控制器 0 提取根因）；</li>
 *   <li>禅道 ZenTao 约定路由：{@code module/<m>/control.php} 内 {@code class X extends control}
 *       的 public 方法按 {@code /<m>-<action>.html} PATH_INFO 形态提取（round2 修复：
 *       zentaopms 入口 0 条根因；ext/ 扩展目录与 model.php 不在约定内）；</li>
 *   <li>Discuz! 模块分发：{@code source/module/<g>/<g>_<m>.php} 每文件一入口，路由
 *       {@code /<g>.php?mod=<m>}（过程式无类，whole-file 审计单元；round2 修复：
 *       discuzx 入口 0 条根因）；</li>
 *   <li>DedeCMS 过程式入口：次级路径段为 {@code member}/{@code plus} 且源码含超全局
 *       输入（$_GET/$_POST/$_REQUEST）的 .php 每文件一入口（round2 修复：dedecms 入口
 *       0 条根因——member/resetpassword.php 密码重置面）。</li>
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

    /** 超全局输入访问（过程式文件的 Web 输入面判据）：$_GET/$_POST/$_REQUEST。 */
    private static final Pattern SUPERGLOBAL_INPUT = Pattern.compile(
            "\\$_(?:GET|POST|REQUEST)\\s*\\[");

    /** 写/改密语义词根（round2 修复：resetpassword 无 save/update 词根，密码类操作即写面）。 */
    private static final Pattern WRITE_NAME = Pattern.compile(
            "^(?i).*(save|update|delete|remove|create|add|insert|submit|modify|edit|password|passwd|pwd).*");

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
            } else if (zentaoConventionApplies(filePath, lines, i)) {
                // 禅道 module/<m>/control.php：class X extends control → /<m>-<action>.html
                Matcher cls = CLASS_DECL.matcher(lines[i]);
                if (cls.find()) {
                    extractZentaoMethods(lines, i, cls.group(1), zentaoModuleOf(filePath), filePath, records);
                }
            }
        }
        // 过程式 whole-file 入口（每文件一条，不在行循环内判重）
        String[] discuzModule = discuzModuleOf(filePath);
        if (discuzModule != null) {
            records.add(buildProcedural("discuz", "/" + discuzModule[0] + ".php?mod=" + discuzModule[1],
                    discuzModule[0] + "_" + discuzModule[1], filePath, lines));
        } else if (dedecmsProceduralApplies(filePath, source)) {
            String stem = fileStem(filePath);
            records.add(buildProcedural("dedecms", "/" + parentSegment(filePath) + "/" + stem + ".php",
                    stem, filePath, lines));
        }
        return records;
    }

    /** ThinkPHP 约定前提：路径含 controller <b>段</b>、非 Laravel Http/Controllers 布局。
     * TP5 类名不要求 Controller 后缀（class QrCode extends Common 合法）——仅排除基类名本身。 */
    private static boolean thinkphpConventionApplies(String filePath, String[] lines, int line) {
        String lowerPath = filePath != null ? filePath.toLowerCase(Locale.ROOT) : "";
        if (lowerPath.contains("http/controllers") || !hasPathSegment(lowerPath, "controller")) {
            return false;
        }
        Matcher cls = CLASS_DECL.matcher(lines[line]);
        return cls.find() && !"Controller".equals(cls.group(1));
    }

    /** 禅道约定前提：路径恰为 module/<m>/control.php（ext/ 扩展与 model.php 不在约定内）。 */
    private static boolean zentaoConventionApplies(String filePath, String[] lines, int line) {
        if (zentaoModuleOf(filePath) == null) {
            return false;
        }
        Matcher cls = CLASS_DECL.matcher(lines[line]);
        return cls.find();
    }

    /** module/<m>/control.php → <m>；其余 null（含 module/<m>/ext/... 与 module/<m>/model.php）。 */
    private static String[] zentaoModuleParts(String filePath) {
        String[] segs = pathSegments(filePath);
        for (int i = 0; i + 2 < segs.length; i++) {
            if ("module".equals(segs[i]) && "control.php".equals(segs[i + 2].toLowerCase(Locale.ROOT))) {
                return new String[]{segs[i + 1]};
            }
        }
        return null;
    }

    private static String zentaoModuleOf(String filePath) {
        String[] parts = zentaoModuleParts(filePath);
        return parts != null ? parts[0] : null;
    }

    /** source/module/<g>/<g>_<m>.php → [g, m]；其余 null（Discuz mod 分发模块）。 */
    private static String[] discuzModuleOf(String filePath) {
        String[] segs = pathSegments(filePath);
        for (int i = 0; i + 3 < segs.length; i++) {
            if ("source".equals(segs[i]) && "module".equals(segs[i + 1])
                    && segs[i + 3].toLowerCase(Locale.ROOT).endsWith(".php")) {
                String group = segs[i + 2];
                String file = segs[i + 3].substring(0, segs[i + 3].length() - 4);
                if (file.length() > group.length() + 1 && file.startsWith(group + "_")) {
                    return new String[]{group, file.substring(group.length() + 1)};
                }
            }
        }
        return null;
    }

    /** DedeCMS 过程式入口：次级路径段为 member/plus 且源码含 Web 输入面信号。
     * DedeCMS 请求变量经 include/common.inc.php 全局注入（member/plus 页面自身不出现
     * $_POST/$_GET，round2 实测 resetpassword.php 无超全局字面量）——输入面判据 =
     * 超全局 或 $dopost/$action 分发变量（DedeCMS 页面级分发约定）。 */
    private static boolean dedecmsProceduralApplies(String filePath, String source) {
        String[] segs = pathSegments(filePath);
        if (segs.length < 3 || !segs[segs.length - 1].toLowerCase(Locale.ROOT).endsWith(".php")) {
            return false;
        }
        String second = segs[1].toLowerCase(Locale.ROOT);
        if (!"member".equals(second) && !"plus".equals(second)) {
            return false;
        }
        return SUPERGLOBAL_INPUT.matcher(source).find()
                || source.contains("$dopost") || source.contains("$action");
    }

    private static String[] pathSegments(String filePath) {
        return filePath != null ? filePath.replace('\\', '/').split("/") : new String[0];
    }

    private static boolean hasPathSegment(String lowerPath, String segment) {
        for (String s : lowerPath.split("/")) {
            if (segment.equals(s)) {
                return true;
            }
        }
        return false;
    }

    private static String parentSegment(String filePath) {
        String[] segs = pathSegments(filePath);
        return segs.length >= 2 ? segs[segs.length - 2] : "";
    }

    private static String fileStem(String filePath) {
        String[] segs = pathSegments(filePath);
        String last = segs.length > 0 ? segs[segs.length - 1] : "";
        int dot = last.lastIndexOf('.');
        return dot > 0 ? last.substring(0, dot) : last;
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

    /** 禅道 control 类体（大括号深度归零）内的 public 方法 → /<module>-<action>.html（PATH_INFO 形态）。 */
    private static void extractZentaoMethods(String[] lines, int classLine,
                                             String className, String moduleName, String filePath,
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
                records.add(build("zentao", "ANY", "/" + moduleName + "-" + methodName + ".html",
                        className, methodName, filePath, j + 1, lines));
            }
        }
    }

    /** 过程式 whole-file 入口（Discuz 模块/DedeCMS 页面）：methodName=文件词干（巡检 whole-file 审计单元）。 */
    private static EntryRecord buildProcedural(String framework, String route, String stem,
                                               String filePath, String[] lines) {
        return build(framework, "ANY", route, stem, stem, filePath, 1, lines);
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
            // 过程式（Discuz/DedeCMS）输入面：$_GET['uid'] / $_POST['aid'] 形态
            if (line.matches(".*\\$_(?:get|post|request)\\[['\"](?:\\w*id|uid|aid|tid|pid|fid)['\"].*")) {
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
