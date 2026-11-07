package com.codeaudit.code_audit_backend.scan.inventory;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Node.js 源入口近似提取器（多语言基准驱动，2026-11-01）——
 * 以 Express 路由注册形态（app.get/post/put/delete/patch/use）识别对外入口。
 *
 * <p>覆盖形态：Express 路由回调（app.get('/path', handler)）、
 * Express 中间件（app.use(middleware)）、Router 路由（router.get()）。
 * 文本级近似（与 GoSourceEntryExtractor 同级语义）。</p>
 */
public final class NodeSourceEntryExtractor {

    private NodeSourceEntryExtractor() {
    }

    /** Express 路由注册：app.METHOD('path', handler) / router.METHOD('path', handler) */
    private static final Pattern EXPRESS_ROUTE = Pattern.compile(
            "\\b(?:app|router)\\.(get|post|put|delete|patch|all)\\s*\\(\\s*['\"]([^'\"]+)['\"]");

    /** Express 中间件注册：app.use(middleware) / app.use('/path', middleware) */
    private static final Pattern EXPRESS_MIDDLEWARE = Pattern.compile(
            "\\b(?:app|router)\\.use\\s*\\(\\s*(?:['\"]([^'\"]+)['\"]\\s*,\\s*)?(\\w+)");

    /** 具名回调引用：app.get('/x', handler[, ...])——入口名用真实 handler 函数名
     * （各语言 Web 输入源判定调研 §10-4：此前恒取路由末段，logicalId 与 worker
     * findings 的 handler 名脱钩，跨流合并键失真）。 */
    private static final Pattern NAMED_HANDLER_ARG = Pattern.compile(
            "\\s*,\\s*(\\w+)\\s*[,)]");

    /** HTTP 动词映射 */
    private static final List<String> VERBS = java.util.Arrays.asList(
            "get", "post", "put", "delete", "patch");

    public static List<EntryRecord> extract(String source, String filePath) {
        List<EntryRecord> records = new ArrayList<EntryRecord>();
        if (source == null || source.trim().isEmpty()) {
            return records;
        }
        String[] lines = source.split("\\r?\\n", -1);

        for (int i = 0; i < lines.length; i++) {
            String line = lines[i];
            Matcher route = EXPRESS_ROUTE.matcher(line);
            if (route.find()) {
                String verb = route.group(1).toUpperCase(Locale.ROOT);
                String path = route.group(2);
                EntryRecord record = new EntryRecord();
                record.setFramework("express");
                record.setEntryKind(EntryRecord.EntryKind.ANNOTATION_ROUTE);
                record.setHttpMethod(verb);
                record.setRoute(path);
                // 入口名：优先真实 handler 函数名（app.get('/x', handler)）；
                // 匿名回调（(req,res)=>）无可解析名，回落路由末段（/admin/users/all → all）
                String name = namedHandlerAfter(line, route.end());
                if (name == null) {
                    String[] segments = path.split("/");
                    name = segments.length > 0 ? segments[segments.length - 1] : "handler";
                    if (name.isEmpty()) { name = "handler"; }
                }
                record.setClassName(name);
                record.setMethodName(name);
                record.setFilePath(filePath);
                record.setLine(i + 1);
                record.setLogicalId(filePath + "#" + name + "#" + (i + 1));
                fillProfile(record, name, path, source, i);
                record.setPriorityScore(score(record));
                records.add(record);
                continue;
            }

            Matcher middleware = EXPRESS_MIDDLEWARE.matcher(line);
            if (middleware.find()) {
                String middlewareName = middleware.group(2);
                if (middlewareName == null || middlewareName.equals("express")) {
                    continue; // app.use(express.json()) 等内置中间件跳过
                }
                EntryRecord record = new EntryRecord();
                record.setFramework("express");
                record.setEntryKind(EntryRecord.EntryKind.CONFIG_DECLARED);
                record.setRoute(middleware.group(1) != null ? middleware.group(1) : "*");
                record.setClassName(middlewareName);
                record.setMethodName(middlewareName);
                record.setFilePath(filePath);
                record.setLine(i + 1);
                record.setLogicalId(filePath + "#" + middlewareName + "#" + (i + 1));
                record.getParamProfile().setMiddlewareShaped(true);
                // 中间件含 admin/auth/guard 关键字 → 高优先
                String lower = middlewareName.toLowerCase(Locale.ROOT);
                if (lower.contains("admin") || lower.contains("auth") || lower.contains("guard")
                        || lower.contains("role") || lower.contains("permission")) {
                    record.getParamProfile().setAdminFlavored(true);
                }
                record.setPriorityScore(score(record));
                records.add(record);
            }
        }
        return records;
    }

    /**
     * 路由路径实参之后找具名回调引用（app.get('/x', mw, handler) → handler）；匿名/数组中间件返回 null。
     * lookingAt 锚定实参序列逐个推进——find 会跳到 (req, res) 内层逗号误捕 res。
     * 2026-11-05 修复：旧实现只取首个具名实参，带前置中间件（requireAuth 等，Express
     * 高价值路由的典型写法）时入口名取到中间件名，logicalId 与 worker findings 跨流
     * 合并键失真；改为取<b>最后一个</b>具名实参（Express 语义：参数表末尾的函数才是
     * handler，前面的是中间件），且只有完整走到调用收尾 ')' 才认可——中途遇到匿名
     * 回调（(req,res)=>）即整体放弃，回落路由末段（不把中间件名当 handler）。
     */
    private static String namedHandlerAfter(String line, int fromIndex) {
        Matcher named = NAMED_HANDLER_ARG.matcher(line);
        int regionStart = fromIndex;
        String handler = null;
        boolean reachedEnd = false;
        while (true) {
            named.region(regionStart, line.length());
            if (!named.lookingAt()) {
                break;
            }
            String candidate = named.group(1);
            // 'function'/'async' 是 function 表达式前缀，非回调名
            if (!"function".equals(candidate) && !"async".equals(candidate)) {
                handler = candidate;
            }
            if (line.charAt(named.end() - 1) == ')') {
                reachedEnd = true;
                break;
            }
            // 模式以「参数前的逗号」开头——停在结尾逗号上，让下一次匹配从该分隔符继续
            regionStart = named.end() - 1;
        }
        return reachedEnd ? handler : null;
    }

    private static void fillProfile(EntryRecord record, String name, String path, String source, int declLine) {
        EntryRecord.ParamProfile profile = record.getParamProfile();
        String lowerName = name.toLowerCase(Locale.ROOT);
        String lowerPath = path.toLowerCase(Locale.ROOT);
        profile.setAdminFlavored(lowerPath.contains("admin") || lowerName.contains("admin")
                || lowerPath.contains("manage") || lowerName.contains("manage"));
        profile.setWriteOperation(lowerName.matches(".*(save|update|delete|remove|create|add|insert|wipe).*")
                || lowerName.contains("auth") || lowerName.contains("login"));
        // 窗口扫描：URL 中的 ID 参数与角色参数
        String[] lines = source.split("\\r?\\n", -1);
        int end = Math.min(lines.length, declLine + 20);
        for (int i = declLine; i < end; i++) {
            String l = lines[i];
            if (l.matches("(?i).*(?:params|query|body)\\.(?:id|uid|userId|orderId).*")) {
                profile.setTakesExternalId(true);
            }
            if (l.matches("(?i).*(?:params|query|body)\\.(?:role|isAdmin|permission).*")) {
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
                + (p.isWriteOperation() ? 2 : 0)
                + (p.isMiddlewareShaped() ? 2 : 0);
    }
}
