package com.codeaudit.code_audit_backend.agent;

import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Component
public class PolyglotAuthorizationSurfaceAnalyzer implements SecurityAgentAnalyzer {

    private static final int MAX_ENTRIES = 8000;
    private static final long MAX_SOURCE_BYTES = 2L * 1024L * 1024L;
    private static final Set<String> SOURCE_EXTENSIONS = Collections.unmodifiableSet(
            new LinkedHashSet<String>(Arrays.asList(
                    ".js", ".jsx", ".ts", ".tsx", ".py", ".go", ".cs", ".rb", ".php")));
    private static final Pattern EXPRESS_ROUTE = Pattern.compile(
            "\\b(?:app|router|route)\\s*\\.\\s*(get|post|put|patch|delete)\\s*\\(\\s*['\"]([^'\"]+)['\"]",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern FASTAPI_ROUTE = Pattern.compile(
            "@\\w+\\s*\\.\\s*(get|post|put|patch|delete|route)\\s*\\(\\s*['\"]([^'\"]+)['\"]([^)]*)",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern GO_ROUTE = Pattern.compile(
            "\\b(?:r|router|group|api|engine)\\s*\\.\\s*(GET|POST|PUT|PATCH|DELETE)\\s*\\(\\s*\"([^\"]+)\"",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern DOTNET_ROUTE = Pattern.compile(
            "\\[\\s*Http(Get|Post|Put|Patch|Delete)\\s*(?:\\(\\s*\"([^\"]*)\"\\s*\\))?",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern RUBY_ROUTE = Pattern.compile(
            "^\\s*(get|post|put|patch|delete)\\s+['\"]([^'\"]+)['\"]",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern PHP_ROUTE = Pattern.compile(
            "Route::\\s*(get|post|put|patch|delete)\\s*\\(\\s*['\"]([^'\"]+)['\"]",
            Pattern.CASE_INSENSITIVE);
    private static final String[] AUTH_GUARD_MARKERS = {
            "passport.authenticate", "requireauth", "requireauthz", "authorize(",
            "authguard", "useguards", "canactivate", "jwtguard", "ensureauthenticated",
            "isauthenticated", "verifytoken", "checkpermission", "checkrole",
            "permission_required", "login_required", "current_user", "get_current_user",
            "depends(getcurrentuser", "depends(get_current_user", "security(",
            "authenticate_user!", "before_action:authenticate", "before_action :authenticate",
            "[authorize", "iauthorizationservice", "user.identity.isauthenticated",
            "authmiddleware", "middleware('auth", "->middleware('auth",
            "casbin", "rbac", "policy.authorize", "authorize!"
    };
    private static final String[] SENSITIVE_PATH_MARKERS = {
            "admin", "user", "role", "permission", "account", "tenant", "project",
            "finding", "vulnerability", "task", "report", "config", "setting",
            "secret", "token", "credential", "audit", "log", "export", "import"
    };
    private static final String[] SENSITIVE_BODY_MARKERS = {
            "delete", "update", "remove", "save", "create", "insert", "patch",
            "repository.", "db.", "dao.", "model.", "service.", "prisma.",
            "sequelize.", "typeorm", "mongoose", "gorm.", "entityframework"
    };

    @Override
    public String module() {
        return SecurityAgentModules.AUTHZ;
    }

    @Override
    public List<SecurityAgentCandidate> analyze(SecurityAgentAnalysisContext context) throws Exception {
        List<SecurityAgentSourceReader.SourceFile> sources = SecurityAgentSourceReader.read(
                context.getArtifactPath(), SOURCE_EXTENSIONS, MAX_ENTRIES, MAX_SOURCE_BYTES);
        Map<String, SecurityAgentCandidate> findings =
                new LinkedHashMap<String, SecurityAgentCandidate>();
        for (SecurityAgentSourceReader.SourceFile source : sources) {
            analyzeSource(context, source, findings);
        }
        return new ArrayList<SecurityAgentCandidate>(findings.values());
    }

    private void analyzeSource(SecurityAgentAnalysisContext context,
                               SecurityAgentSourceReader.SourceFile source,
                               Map<String, SecurityAgentCandidate> findings) {
        List<String> lines = source.getLines();
        for (int i = 0; i < lines.size(); i++) {
            RouteEntry route = resolveRoute(source.getPath(), lines, i);
            if (route == null) {
                continue;
            }
            String window = join(lines, Math.max(0, i - 8), Math.min(lines.size() - 1, i + 16));
            boolean guardObserved = hasAuthGuard(window);
            int sinkLine = findSinkLine(lines, i, route);
            boolean stateChanging = isStateChanging(route.method);
            boolean sensitive = isSensitive(route.path, window);
            if (!stateChanging && !sensitive) {
                continue;
            }
            String ruleKey = stateChanging
                    ? "AUTHZ_MISSING_MUTATION_GUARD"
                    : "AUTHZ_SENSITIVE_ENDPOINT_UNGUARDED";
            String signal = stateChanging
                    ? "mutation-endpoint-without-authorization"
                    : "sensitive-endpoint-without-authorization";
            Map<String, Object> evidence = SecurityAgentCandidateSupport.evidence(signal, sinkLine);
            evidence.put("language", route.language);
            evidence.put("framework", route.framework);
            evidence.put("method", route.method);
            evidence.put("mapping", route.path);
            evidence.put("entryLine", i + 1);
            evidence.put("sinkLine", sinkLine);
            evidence.put("authorizationGuard", guardObserved ? "observed" : "not-observed");
            evidence.put("requiredDimensions", java.util.Arrays.asList("ACTION", "OBJECT", "TENANT"));
            evidence.put("detectedSink", stateChanging ? "state-changing-route" : "sensitive-route");
            evidence.put("routeWindowLineCount", 25);
            evidence.put("evidenceLevel", SecurityAgentEvidenceLevel.E2.value());
            add(findings, SecurityAgentCandidateSupport.candidate(
                    context, module(), ruleKey, source.getPath(), sinkLine,
                    route.framework + "|" + route.method + "|" + route.path,
                    stateChanging ? "多语言写入口控制与资源范围核查" : "多语言入口控制作用域核查",
                    stateChanging ? "HIGH" : "MEDIUM",
                    stateChanging ? 0.78D : 0.72D,
                    "在 " + route.framework + " 中定位到路由与业务窗口；控制标记是否存在不能单独判定资源范围，需核查实现与挂载。",
                    "为该路由配置认证中间件/装饰器，并在业务处理函数内按当前主体执行角色、租户或对象级授权。",
                    evidence));
        }
    }

    private RouteEntry resolveRoute(String path, List<String> lines, int index) {
        String line = lines.get(index);
        String lowerPath = path.toLowerCase(Locale.ROOT);
        if (lowerPath.endsWith(".go")) {
            return match(line, GO_ROUTE, "Go/Gin-Echo", "Go");
        }
        if (lowerPath.endsWith(".py")) {
            return match(line, FASTAPI_ROUTE, "Python/FastAPI-Flask", "Python");
        }
        if (lowerPath.endsWith(".cs")) {
            RouteEntry route = match(line, DOTNET_ROUTE, "ASP.NET Core", "C#");
            if (route != null && !StringUtils.hasText(route.path)) {
                route.path = resolveDotNetRoutePath(lines, index);
            }
            return route;
        }
        if (lowerPath.endsWith(".rb")) {
            return match(line, RUBY_ROUTE, "Ruby/Rails-Sinatra", "Ruby");
        }
        if (lowerPath.endsWith(".php")) {
            return match(line, PHP_ROUTE, "PHP/Laravel", "PHP");
        }
        RouteEntry route = match(line, EXPRESS_ROUTE, "Node/Express", "JavaScript/TypeScript");
        if (route != null) {
            return route;
        }
        route = match(line, FASTAPI_ROUTE, "Python/FastAPI-Flask", "Python");
        if (route != null) {
            return route;
        }
        route = match(line, GO_ROUTE, "Go/Gin-Echo", "Go");
        if (route != null) {
            return route;
        }
        route = match(line, DOTNET_ROUTE, "ASP.NET Core", "C#");
        if (route != null) {
            if (!StringUtils.hasText(route.path)) {
                route.path = resolveDotNetRoutePath(lines, index);
            }
            return route;
        }
        if (lowerPath.endsWith(".rb")) {
            route = match(line, RUBY_ROUTE, "Ruby/Rails-Sinatra", "Ruby");
            if (route != null) {
                return route;
            }
        }
        return match(line, PHP_ROUTE, "PHP/Laravel", "PHP");
    }

    private RouteEntry match(String line, Pattern pattern, String framework, String language) {
        Matcher matcher = pattern.matcher(line);
        if (!matcher.find()) {
            return null;
        }
        String method = matcher.group(1);
        String path = matcher.groupCount() >= 2 ? matcher.group(2) : "";
        return new RouteEntry(language, framework, normalizeMethod(method), path);
    }

    private String resolveDotNetRoutePath(List<String> lines, int index) {
        for (int i = Math.max(0, index - 5); i <= Math.min(lines.size() - 1, index + 2); i++) {
            Matcher matcher = Pattern.compile("\\[\\s*Route\\s*\\(\\s*\"([^\"]+)\"").matcher(lines.get(i));
            if (matcher.find()) {
                return matcher.group(1);
            }
        }
        return "";
    }

    private boolean hasAuthGuard(String window) {
        String compact = window.toLowerCase(Locale.ROOT).replaceAll("\\s+", "");
        for (String marker : AUTH_GUARD_MARKERS) {
            if (compact.contains(marker.toLowerCase(Locale.ROOT).replaceAll("\\s+", ""))) {
                return true;
            }
        }
        return false;
    }

    private int findSinkLine(List<String> lines, int entryIndex, RouteEntry route) {
        if (isStateChanging(route.method)) {
            for (int i = entryIndex; i <= Math.min(lines.size() - 1, entryIndex + 16); i++) {
                String lower = lines.get(i).toLowerCase(Locale.ROOT);
                for (String marker : SENSITIVE_BODY_MARKERS) {
                    if (lower.contains(marker)) {
                        return i + 1;
                    }
                }
            }
        }
        return entryIndex + 1;
    }

    private boolean isStateChanging(String method) {
        String value = method != null ? method.toUpperCase(Locale.ROOT) : "";
        return "POST".equals(value) || "PUT".equals(value)
                || "PATCH".equals(value) || "DELETE".equals(value);
    }

    private boolean isSensitive(String routePath, String window) {
        String value = (safe(routePath) + " " + safe(window)).toLowerCase(Locale.ROOT);
        for (String marker : SENSITIVE_PATH_MARKERS) {
            if (value.contains(marker)) {
                return true;
            }
        }
        return false;
    }

    private String normalizeMethod(String method) {
        if (!StringUtils.hasText(method)) {
            return "GET";
        }
        return method.trim().toUpperCase(Locale.ROOT);
    }

    private void add(Map<String, SecurityAgentCandidate> findings,
                     SecurityAgentCandidate candidate) {
        findings.put(candidate.getFingerprint(), candidate);
    }

    private String join(List<String> lines, int start, int end) {
        StringBuilder builder = new StringBuilder();
        for (int i = Math.max(0, start); i <= Math.min(lines.size() - 1, end); i++) {
            builder.append(lines.get(i)).append('\n');
        }
        return builder.toString();
    }

    private String safe(String value) {
        return value == null ? "" : value;
    }

    private static final class RouteEntry {
        private final String language;
        private final String framework;
        private final String method;
        private String path;

        private RouteEntry(String language, String framework, String method, String path) {
            this.language = language;
            this.framework = framework;
            this.method = method;
            this.path = path;
        }
    }
}
