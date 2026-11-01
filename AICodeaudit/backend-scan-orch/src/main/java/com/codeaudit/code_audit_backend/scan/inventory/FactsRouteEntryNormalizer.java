package com.codeaudit.code_audit_backend.scan.inventory;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 多语言 worker facts.routes → {@link EntryRecord} 归一器（TODO-191 PR-A 承载，PR-F 接线）。
 *
 * <p>Node（{@code pipeline.js} → facts 顶层 {@code routes:[{method,path,handlerLogicalId}]}，
 * schema {@code node-facts-v1}）、C#（{@code RoslynAnalyzer#ExtractRoutes}）、PHP
 * （{@code AstFactExtractor}，{@code 短类名@方法} 形态）三类 worker 已产路由表；
 * Go 无路由表（PR-F 以 Handler 形参形态近似）。本归一器是纯函数，扫描期把 worker
 * facts 的 routes 数组传入即可并入清单。</p>
 */
public final class FactsRouteEntryNormalizer {

    private FactsRouteEntryNormalizer() {
    }

    /**
     * 归一 worker facts 的 routes 数组。
     *
     * @param routes   形如 [{method,path,handlerLogicalId}] 或 {method,handler}（PHP 无显式 path）
     * @param language 项目语言（node/javascript/csharp/php，框架标签派生用）
     * @param filePath facts 来源文件路径（logicalId 兜底）
     */
    public static List<EntryRecord> normalize(List<Map<String, Object>> routes, String language, String filePath) {
        List<EntryRecord> records = new ArrayList<EntryRecord>();
        if (routes == null) {
            return records;
        }
        String framework = frameworkOf(language);
        for (Map<String, Object> route : routes) {
            if (route == null) {
                continue;
            }
            EntryRecord record = new EntryRecord();
            record.setFramework(framework);
            record.setEntryKind(EntryRecord.EntryKind.ANNOTATION_ROUTE);
            Object method = route.get("method");
            record.setHttpMethod(method != null ? String.valueOf(method).toUpperCase(Locale.ROOT) : null);
            Object path = route.get("path");
            record.setRoute(path != null ? String.valueOf(path) : null);
            Object handler = route.get("handlerLogicalId") != null ? route.get("handlerLogicalId") : route.get("handler");
            String handlerText = handler != null ? String.valueOf(handler) : "";
            record.setMethodName(extractMethodName(handlerText));
            record.setClassName(extractClassName(handlerText));
            record.setLogicalId(handlerText.isEmpty() ? filePath : handlerText);
            record.setFilePath(handlerText.isEmpty() ? filePath : handlerText);
            EntryRecord.ParamProfile profile = record.getParamProfile();
            String httpMethod = record.getHttpMethod();
            profile.setWriteOperation(httpMethod != null
                    && ("POST".equals(httpMethod) || "PUT".equals(httpMethod)
                        || "DELETE".equals(httpMethod) || "PATCH".equals(httpMethod)));
            String lowerRoute = record.getRoute() != null ? record.getRoute().toLowerCase(Locale.ROOT) : "";
            String lowerHandler = handlerText.toLowerCase(Locale.ROOT);
            profile.setAdminFlavored(lowerRoute.contains("admin") || lowerRoute.contains("manage")
                    || lowerRoute.contains("console") || lowerHandler.contains("admin"));
            record.setPriorityScore(score(profile));
            records.add(record);
        }
        return records;
    }

    private static int score(EntryRecord.ParamProfile profile) {
        return 1
                + (profile.isAdminFlavored() ? 4 : 0)
                + (profile.isTakesExternalId() ? 3 : 0)
                + (profile.isTakesRoleParam() ? 3 : 0)
                + (profile.isWriteOperation() ? 2 : 0);
    }

    private static String frameworkOf(String language) {
        if (language == null) {
            return "unknown";
        }
        String lower = language.toLowerCase(Locale.ROOT);
        if (lower.contains("node") || lower.contains("javascript")) {
            return "node";
        }
        if (lower.contains("csharp") || lower.contains("c#")) {
            return "csharp";
        }
        if (lower.contains("php")) {
            return "php";
        }
        if (lower.contains("go")) {
            return "go";
        }
        return lower;
    }

    /** handlerLogicalId 形态：路径#方法#行 或 短类名@方法（PHP）。 */
    private static String extractMethodName(String handlerLogicalId) {
        if (handlerLogicalId.contains("#")) {
            String[] parts = handlerLogicalId.split("#");
            return parts.length >= 2 ? parts[parts.length - 2] : handlerLogicalId;
        }
        if (handlerLogicalId.contains("@")) {
            int at = handlerLogicalId.lastIndexOf('@');
            return handlerLogicalId.substring(at + 1);
        }
        return handlerLogicalId;
    }

    private static String extractClassName(String handlerLogicalId) {
        if (handlerLogicalId.contains("#")) {
            String head = handlerLogicalId.substring(0, handlerLogicalId.indexOf('#'));
            int slash = Math.max(head.lastIndexOf('/'), head.lastIndexOf('\\'));
            String base = slash >= 0 ? head.substring(slash + 1) : head;
            int dot = base.lastIndexOf('.');
            return dot > 0 ? base.substring(0, dot) : base;
        }
        if (handlerLogicalId.contains("@")) {
            return handlerLogicalId.substring(0, handlerLogicalId.lastIndexOf('@'));
        }
        return null;
    }
}
