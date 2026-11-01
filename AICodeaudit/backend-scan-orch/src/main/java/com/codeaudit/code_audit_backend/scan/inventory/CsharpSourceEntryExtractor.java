package com.codeaudit.code_audit_backend.scan.inventory;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * C# 源入口近似提取器（多语言基准驱动，2026-11-01）——
 * 以 ASP.NET Core 控制器路由注解形态（[HttpGet]/[HttpPost]/[Route]）识别对外入口。
 *
 * <p>覆盖形态：ASP.NET Core 控制器方法注解路由、类级 [Route] 前缀拼接、
 * [Authorize]/[AllowAnonymous] 控制面属性。</p>
 */
public final class CsharpSourceEntryExtractor {

    private CsharpSourceEntryExtractor() {
    }

    /** 方法级 HTTP 动词注解：[HttpGet("path")] / [HttpPost] 等 */
    private static final Pattern HTTP_METHOD_ATTR = Pattern.compile(
            "\\[(HttpGet|HttpPost|HttpPut|HttpDelete|HttpPatch)(?:\\(\"([^\"]*)\"\\))?\\]");

    /** 类级路由前缀：[Route("api/controller")] */
    private static final Pattern CLASS_ROUTE_ATTR = Pattern.compile(
            "\\[Route\\(\"([^\"]*)\"\\)\\]");

    /** 控制器类声明：public class XxxController : ControllerBase */
    private static final Pattern CONTROLLER_CLASS = Pattern.compile(
            "(?:public|internal)\\s+(?:sealed\\s+|abstract\\s+)?class\\s+(\\w+Controller)");

    /** 方法声明：public IActionResult MethodName(...) / public async Task<...> MethodName(...) */
    private static final Pattern METHOD_DECL = Pattern.compile(
            "public\\s+(?:async\\s+)?(?:virtual\\s+|override\\s+)?\\S+\\s+(\\w+)\\s*\\(");

    /** 控制面属性：[Authorize] / [AllowAnonymous] */
    private static final Pattern CONTROL_PLANE_ATTR = Pattern.compile(
            "\\[(Authorize|AllowAnonymous|AuthorizeAttribute)\\b[^\\]]*\\]");

    /** Web 绑定属性：[FromQuery]/[FromRoute]/[FromBody]/[FromHeader] */
    private static final Pattern WEB_BINDING_ATTR = Pattern.compile(
            "\\[(FromQuery|FromRoute|FromBody|FromHeader|FromForm)\\b[^\\]]*?\\]\\s*\\S+\\s+(\\w+)");

    private static final Set<String> VERB_MAP = new HashSet<String>();
    static {
        VERB_MAP.add("HttpGet"); VERB_MAP.add("HttpPost");
        VERB_MAP.add("HttpPut"); VERB_MAP.add("HttpDelete");
        VERB_MAP.add("HttpPatch");
    }

    public static List<EntryRecord> extract(String source, String filePath) {
        List<EntryRecord> records = new ArrayList<EntryRecord>();
        if (source == null || source.trim().isEmpty()) {
            return records;
        }
        String[] lines = source.split("\\r?\\n", -1);

        String className = "";
        String classRoutePrefix = "";
        boolean inController = false;
        String pendingVerb = null;
        String pendingRoute = null;
        int attrLine = -1;

        for (int i = 0; i < lines.length; i++) {
            String line = lines[i].trim();

            // 类声明
            Matcher cls = CONTROLLER_CLASS.matcher(line);
            if (cls.find()) {
                className = cls.group(1);
                inController = true;
                continue;
            }

            // 类级 Route 前缀（可能在 class 声明之前出现）
            Matcher route = CLASS_ROUTE_ATTR.matcher(line);
            if (route.find()) {
                classRoutePrefix = route.group(1);
                continue;
            }

            // 控制面属性（[Authorize]/[AllowAnonymous]）——提取为控制面入口
            Matcher ctrl = CONTROL_PLANE_ATTR.matcher(line);
            if (ctrl.find()) {
                // 仅在类级（不在方法级）时提取控制面
                // 简化处理：文件中首个 [Authorize] 视为类级
                if (records.stream().noneMatch(r -> "control-plane".equals(r.getFramework()))) {
                    EntryRecord record = new EntryRecord();
                    record.setFramework("control-plane");
                    record.setEntryKind(EntryRecord.EntryKind.CONFIG_DECLARED);
                    record.setClassName(className.isEmpty() ? "Controller" : className);
                    record.setMethodName(className.isEmpty() ? "Controller" : className);
                    record.setFilePath(filePath);
                    record.setLine(i + 1);
                    record.setLogicalId(filePath + "#" + (className.isEmpty() ? "Controller" : className) + "#" + (i + 1));
                    record.getParamProfile().setAdminFlavored(true);
                    record.getParamProfile().setMiddlewareShaped(true);
                    record.setPriorityScore(5 + 4);
                    records.add(record);
                }
            }

            // 方法级 HTTP 动词注解
            Matcher m = HTTP_METHOD_ATTR.matcher(line);
            if (m.find()) {
                pendingVerb = m.group(1).replace("Http", "").toUpperCase(Locale.ROOT);
                pendingRoute = m.group(2) != null ? m.group(2) : "";
                attrLine = i;
                continue;
            }

            // 方法声明（跟在动词注解后）
            if (pendingVerb != null) {
                Matcher md = METHOD_DECL.matcher(line);
                if (md.find()) {
                    String methodName = md.group(1);
                    String fullRoute = classRoutePrefix.isEmpty() ? pendingRoute
                            : classRoutePrefix + "/" + pendingRoute;

                    EntryRecord record = new EntryRecord();
                    record.setFramework("aspnet");
                    record.setEntryKind(EntryRecord.EntryKind.ANNOTATION_ROUTE);
                    record.setHttpMethod(pendingVerb);
                    record.setRoute(fullRoute.isEmpty() ? "/" : fullRoute);
                    record.setClassName(className);
                    record.setMethodName(methodName);
                    record.setFilePath(filePath);
                    record.setLine(attrLine + 1);
                    record.setLogicalId(filePath + "#" + methodName + "#" + (attrLine + 1));
                    fillProfile(record, methodName, fullRoute, source, i, lines);
                    record.setPriorityScore(score(record));
                    records.add(record);
                    pendingVerb = null;
                    pendingRoute = null;
                    continue;
                }
            }
        }
        return records;
    }

    private static void fillProfile(EntryRecord record, String methodName, String route,
                                     String source, int declLine, String[] lines) {
        EntryRecord.ParamProfile profile = record.getParamProfile();
        String lowerName = methodName.toLowerCase(Locale.ROOT);
        String lowerRoute = route.toLowerCase(Locale.ROOT);
        profile.setAdminFlavored(lowerRoute.contains("admin") || lowerName.contains("admin")
                || lowerName.contains("manage") || lowerRoute.contains("manage"));
        profile.setWriteOperation(lowerName.matches(".*(save|update|delete|remove|create|add|insert|wipe|put|post).*")
                || lowerName.contains("auth") || lowerName.contains("login"));

        // 窗口扫描方法签名：[FromQuery] string id → takesExternalId
        int end = Math.min(lines.length, declLine + 5);
        for (int i = declLine; i < end; i++) {
            String l = lines[i];
            Matcher binding = WEB_BINDING_ATTR.matcher(l);
            while (binding.find()) {
                String paramName = binding.group(2).toLowerCase(Locale.ROOT);
                if (paramName.matches(".*(id|uid|userid|orderid).*")) {
                    profile.setTakesExternalId(true);
                }
                if (paramName.matches(".*(role|permission|isadmin).*")) {
                    profile.setTakesRoleParam(true);
                }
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
