package com.codeaudit.code_audit_backend.scan.inventory;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Collections;
import java.util.LinkedHashMap;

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
        return normalize(routes, Collections.<Map<String, Object>>emptyList(), language, filePath);
    }

    public static List<EntryRecord> normalize(List<Map<String, Object>> routes,
                                               List<Map<String, Object>> nodes,
                                               String language, String filePath) {
        List<EntryRecord> records = new ArrayList<EntryRecord>();
        if (routes == null) {
            return records;
        }
        String framework = frameworkOf(language);
        Map<String, Map<String, Object>> symbols = new LinkedHashMap<String, Map<String, Object>>();
        if (nodes != null) {
            for (Map<String, Object> node : nodes) {
                if (node == null) {
                    continue;
                }
                Map<String, Object> flattened = new LinkedHashMap<String, Object>(node);
                if (node.get("properties") instanceof Map) {
                    flattened.putAll((Map<String, Object>) node.get("properties"));
                }
                String logicalId = firstText(flattened, "logicalId", "id", "key");
                if (logicalId != null) {
                    symbols.put(logicalId, flattened);
                }
            }
        }
        for (Map<String, Object> route : expandBindings(routes)) {
            if (route == null) {
                continue;
            }
            EntryRecord record = new EntryRecord();
            record.setFramework(framework);
            record.setLanguage(language);
            record.getProvenance().add("worker:routes");
            for (String binding : new String[]{"host", "version", "dispatcher", "topic", "rpcMethod", "field"}) {
                if (route.containsKey(binding)) {
                    record.getTransportBinding().put(binding, route.get(binding));
                }
            }
            record.getMountChain().addAll(mapRows(route.get("mountChain")));
            for (Map<String, Object> sourceControl : mapRows(route.get("controlBindings"))) {
                Map<String, Object> control = new LinkedHashMap<String, Object>(sourceControl);
                String status = firstText(control, "status");
                if (!java.util.Arrays.asList("REGISTERED", "MATCHED", "EXCLUDED", "UNKNOWN").contains(status)) {
                    control.put("status", "UNKNOWN");
                }
                record.getControlBindings().add(control);
            }
            record.setEntryKind(EntryRecord.EntryKind.ANNOTATION_ROUTE);
            Object method = route.get("method");
            record.setHttpMethod(method != null ? String.valueOf(method).toUpperCase(Locale.ROOT) : null);
            Object path = route.get("path");
            record.setRoute(path != null ? String.valueOf(path) : null);
            String discoveryKind = firstText(route, "discoveryKind");
            if ("python".equalsIgnoreCase(framework) && java.util.Arrays.asList("PYTHON_HANDLER_DECLARATION", "PYTHON_MOUNT_CANDIDATE").contains(discoveryKind)) {
                record.getTransportBinding().put("discoveryKind", discoveryKind);
                record.getTransportBinding().put("sourceDeclarationRouteId", route.get("sourceDeclarationRouteId"));
                record.getProvenance().add("worker:python-entry-discovery/1");
                if ("PYTHON_HANDLER_DECLARATION".equals(discoveryKind)) {
                    record.setEntryKind(EntryRecord.EntryKind.CONFIG_DECLARED);
                    record.setHttpMethod(null);
                    record.setRoute(null);
                }
            }
            Object handler = route.get("handlerLogicalId") != null ? route.get("handlerLogicalId") : route.get("handler");
            String handlerText = handler != null ? String.valueOf(handler) : "";
            Map<String, Object> symbol = symbols.get(handlerText);
            String symbolName = symbol != null ? firstText(symbol, "name", "methodName") : null;
            record.setMethodName(symbolName != null ? symbolName : extractMethodName(handlerText));
            record.setClassName(extractClassName(handlerText));
            String resolvedPath = firstText(route, "file", "filePath", "sourceFile");
            if (resolvedPath == null && symbol != null) {
                resolvedPath = firstText(symbol, "file", "filePath", "sourceFile");
            }
            if (resolvedPath == null) {
                resolvedPath = filePath;
            }
            record.setLogicalId(handlerText.isEmpty() ? resolvedPath : handlerText);
            record.setFilePath(resolvedPath);
            record.setLine(lineOf(symbol != null ? symbol : route));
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

    private static List<Map<String, Object>> expandBindings(List<Map<String, Object>> routes) {
        List<Map<String, Object>> expanded = new ArrayList<Map<String, Object>>();
        for (Map<String, Object> route : routes) {
            if (route == null) {
                continue;
            }
            Object methods = route.containsKey("methods") ? route.get("methods") : route.get("method");
            Object paths = route.containsKey("paths") ? route.get("paths") : route.get("path");
            List<?> methodValues = methods instanceof List ? (List<?>) methods : Collections.singletonList(methods);
            List<?> pathValues = paths instanceof List ? (List<?>) paths : Collections.singletonList(paths);
            if (methodValues.isEmpty()) {
                methodValues = Collections.singletonList(null);
            }
            if (pathValues.isEmpty()) {
                pathValues = Collections.singletonList(null);
            }
            for (Object method : methodValues) {
                for (Object path : pathValues) {
                    if (expanded.size() >= 5000) {
                        throw new IllegalArgumentException("WORKER_ROUTE_VARIANT_LIMIT");
                    }
                    Map<String, Object> binding = new LinkedHashMap<String, Object>(route);
                    binding.put("method", method);
                    binding.put("path", path);
                    expanded.add(binding);
                }
            }
        }
        return expanded;
    }

    private static List<Map<String, Object>> mapRows(Object value) {
        List<Map<String, Object>> rows = new ArrayList<Map<String, Object>>();
        if (value instanceof List) {
            for (Object item : (List<?>) value) {
                if (item instanceof Map) {
                    rows.add(new LinkedHashMap<String, Object>((Map<String, Object>) item));
                }
            }
        }
        return rows;
    }

    private static String firstText(Map<String, Object> source, String... keys) {
        for (String key : keys) {
            Object value = source.get(key);
            if (value instanceof String && !((String) value).trim().isEmpty()) {
                return (String) value;
            }
        }
        return null;
    }

    private static int lineOf(Map<String, Object> source) {
        for (String key : new String[]{"line", "startLine", "lineNumber", "beginLine"}) {
            Object value = source.get(key);
            if (value != null) {
                try {
                    return Math.max(0, Integer.parseInt(String.valueOf(value)));
                } catch (NumberFormatException ignored) {
                }
            }
        }
        Object location = source.get("location");
        if (location instanceof Map) {
            return lineOf((Map<String, Object>) location);
        }
        return 0;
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
        if (lower.contains("typescript")) {
            return "node";
        }
        if (lower.contains("python")) {
            return "python";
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
            if (parts.length >= 3 && parts[parts.length - 1].matches("\\d+")) {
                return parts[parts.length - 2];
            }
            return parts[parts.length - 1];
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
