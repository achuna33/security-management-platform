package com.codeaudit.code_audit_backend.analysis.php;

import com.codeaudit.code_audit_backend.neo4j.MethodNeo4jIds;
import com.codeaudit.code_audit_backend.neo4j.repository.PhpSemanticGraphRepository;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * PHP 语义分层图构建与落库（三期 M-G1，TODO-037）。
 *
 * 从 worker facts（rawFacts.symbols/routes）+ 既有方法图构建 :PhpFile/:PhpClass/:PhpRoute
 * 语义层与六种关系边——M-P1 的多态层级（interfacesOf/implementorsOf）与五框架路由入口
 * 从 worker 内存固化进图，供查询服务（M-G2）、多跳收窄（M-G3）与前端（M-G5）消费。
 * 纯结构事实，不含值流语义（分层铁律）。
 */
@Service
@Slf4j
public class PhpSemanticGraphPersistenceService {

    private final PhpSemanticGraphRepository repository;

    public PhpSemanticGraphPersistenceService(PhpSemanticGraphRepository repository) {
        this.repository = repository;
    }

    /**
     * 语义层行构建（纯函数，可单测）。
     *
     * @param projectId 项目隔离
     * @param rawSymbols worker facts symbols（含 kind=class 的 fqcn/parent/interfaces/traits）
     * @param routes worker facts routes（framework/httpMethod/uri/action/file/line）
     * @param methodLogicalIds 全部已入图方法的 logicalId（:Method 节点存在性判定）
     */
    public static SemanticRows buildRows(Long projectId,
                                         List<Map<String, Object>> rawSymbols,
                                         List<Map<String, Object>> routes,
                                         List<Map<String, Object>> methodNodes) {
        // logicalId 惯例 php:file#method（仅同文件同名碰撞带 Class:: 前缀）——
        // 类归属必须取 facts 符号的 className 字段，不能从 logicalId 反推（实机暴露 declaredIn=0）
        Map<String, String> classNameByMethod = new HashMap<String, String>();
        Set<String> methodLogicalIds = new LinkedHashSet<String>();
        for (Map<String, Object> node : methodNodes) {
            String logicalId = text(node.get("logicalId"));
            if (logicalId.isEmpty()) {
                continue;
            }
            methodLogicalIds.add(logicalId);
        }
        // 类归属取 facts 原始符号的 className（FQCN）——图节点行的 className 是展示字段
        //（buildGraph 填 file 路径，实机调试暴露），不可作类名
        for (Map<String, Object> symbol : rawSymbols) {
            if (!"method".equals(text(symbol.get("kind")))) {
                continue;
            }
            String symbolLogicalId = text(symbol.get("logicalId"));
            String symbolClassName = text(symbol.get("className"));
            if (!symbolLogicalId.isEmpty() && !symbolClassName.isEmpty()
                    && methodLogicalIds.contains(symbolLogicalId)) {
                classNameByMethod.put(symbolLogicalId, symbolClassName);
            }
        }
        SemanticRows rows = new SemanticRows();
        Set<String> files = new LinkedHashSet<String>();
        // fqcn 小写 => classId；短名 => classId（同文件/全项目两级，与 worker resolveStaticTarget 短名回退同向）
        Map<String, String> classIdByFqcn = new HashMap<String, String>();
        Map<String, String> classIdByShort = new HashMap<String, String>();

        // ---- PhpClass 节点 + 层级边素材 ----
        for (Map<String, Object> symbol : rawSymbols) {
            if (!"class".equals(text(symbol.get("kind")))) {
                continue;
            }
            String fqcn = text(symbol.get("fqcn"));
            if (fqcn.isEmpty()) {
                continue;
            }
            String fqcnLower = fqcn.toLowerCase(Locale.ROOT);
            String classId = classId(projectId, fqcnLower);
            Map<String, Object> row = new HashMap<String, Object>();
            row.put("id", classId);
            row.put("fqcn", fqcn);
            row.put("name", defaultText(text(symbol.get("name")), fqcn));
            row.put("file", text(symbol.get("file")));
            row.put("projectId", projectId);
            row.put("isAbstract", Boolean.TRUE.equals(symbol.get("abstract")));
            row.put("isInterface", Boolean.TRUE.equals(symbol.get("isInterface")));
            rows.classes.add(row);
            classIdByFqcn.put(fqcnLower, classId);
            String shortLower = shortNameLower(fqcn);
            classIdByShort.putIfAbsent(shortLower, classId);
            String file = text(symbol.get("file"));
            if (!file.isEmpty()) {
                files.add(file);
            }
            // EXTENDS / IMPLEMENTS / USES_TRAIT（目标类未入项目符号（vendor）则静默跳过）
            String parent = text(symbol.get("parent"));
            if (!parent.isEmpty()) {
                String parentId = resolveClassId(parent, classIdByFqcn, classIdByShort);
                if (parentId != null) {
                    rows.extendsRows.add(edge(classId, parentId, "parentId"));
                }
            }
            for (String iface : stringList(symbol.get("interfaces"))) {
                String ifaceId = resolveClassId(iface, classIdByFqcn, classIdByShort);
                if (ifaceId != null) {
                    rows.implementsRows.add(edge(classId, ifaceId, "interfaceId"));
                }
            }
            for (String trait : stringList(symbol.get("traits"))) {
                String traitId = resolveClassId(trait, classIdByFqcn, classIdByShort);
                if (traitId != null) {
                    rows.usesTraitRows.add(edge(classId, traitId, "traitId"));
                }
            }
        }

        // ---- 方法层：CONTAINS（file→method）+ DECLARED_IN（method→class）----
        for (String logicalId : methodLogicalIds) {
            String methodId = MethodNeo4jIds.storageId(projectId, logicalId);
            String relPath = relativePathOf(logicalId);
            if (relPath != null) {
                files.add(relPath);
                Map<String, Object> row = new HashMap<String, Object>();
                row.put("fileId", fileId(projectId, relPath));
                row.put("methodId", methodId);
                rows.containsRows.add(row);
            }
            String className = classNameByMethod.get(logicalId);
            if (className == null) {
                className = classNameOf(logicalId); // 同文件同名碰撞形态兜底
            }
            if (className != null) {
                String classId = resolveClassId(className, classIdByFqcn, classIdByShort);
                if (classId != null) {
                    Map<String, Object> row = new HashMap<String, Object>();
                    row.put("methodId", methodId);
                    row.put("classId", classId);
                    rows.declaredInRows.add(row);
                }
            }
        }

        // ---- PhpRoute 节点 + ROUTES_TO ----
        // action → 方法 logicalId：action 形如 "Controller@method"（Laravel/Symfony/CI 统一归一）；
        // 方法定位 = callable symbols 中 name 匹配且 className 短名匹配（与 worker routeEntryIds 同向）
        Map<String, List<String>> methodsByName = new HashMap<String, List<String>>();
        for (String logicalId : methodLogicalIds) {
            String name = plainNameOf(logicalId);
            if (name != null) {
                methodsByName.computeIfAbsent(name.toLowerCase(Locale.ROOT), k -> new ArrayList<String>()).add(logicalId);
            }
        }
        for (Map<String, Object> route : routes) {
            String uri = text(route.get("uri"));
            String action = text(route.get("action"));
            String framework = defaultText(text(route.get("framework")), "UNKNOWN");
            String httpMethod = defaultText(text(route.get("httpMethod")), "ANY");
            Object line = route.get("line");
            String routeId = routeId(projectId, framework, httpMethod, uri, text(route.get("file")), line);
            Map<String, Object> row = new HashMap<String, Object>();
            row.put("id", routeId);
            row.put("framework", framework);
            row.put("httpMethod", httpMethod);
            row.put("uri", uri);
            row.put("action", action);
            row.put("file", text(route.get("file")));
            row.put("line", line);
            row.put("projectId", projectId);
            rows.routes.add(row);
            String file = text(route.get("file"));
            if (!file.isEmpty()) {
                files.add(file);
            }
            String target = resolveActionMethod(action, methodsByName, classNameByMethod);
            if (target != null) {
                Map<String, Object> rel = new HashMap<String, Object>();
                rel.put("routeId", routeId);
                rel.put("methodId", MethodNeo4jIds.storageId(projectId, target));
                rows.routesToRows.add(rel);
            }
        }

        // ---- PhpFile 节点（去重）----
        for (String path : files) {
            Map<String, Object> row = new HashMap<String, Object>();
            row.put("id", fileId(projectId, path));
            row.put("path", path);
            row.put("projectId", projectId);
            rows.files.add(row);
        }
        return rows;
    }

    /** 语义层落库（与 :Method 主图同 graphBuildId；语义层量小直写，不走 pending 两阶段）。 */
    public void persist(Long projectId, String graphBuildId, SemanticRows rows) {
        if (projectId == null || rows == null || rows.isEmpty()) {
            return;
        }
        String buildId = graphBuildId != null ? graphBuildId : "php-semantic:" + System.currentTimeMillis();
        stamp(rows.files, buildId);
        stamp(rows.classes, buildId);
        stamp(rows.routes, buildId);
        stamp(rows.containsRows, buildId);
        stamp(rows.declaredInRows, buildId);
        stamp(rows.extendsRows, buildId);
        stamp(rows.implementsRows, buildId);
        stamp(rows.usesTraitRows, buildId);
        stamp(rows.routesToRows, buildId);
        try {
            repository.mergeFiles(rows.files);
            repository.mergeClasses(rows.classes);
            repository.mergeRoutes(rows.routes);
            repository.mergeContains(rows.containsRows);
            repository.mergeDeclaredIn(rows.declaredInRows);
            repository.mergeExtends(rows.extendsRows);
            repository.mergeImplements(rows.implementsRows);
            repository.mergeUsesTrait(rows.usesTraitRows);
            repository.mergeRoutesTo(rows.routesToRows);
            log.info("[PHP_SAST] 语义分层图落库完成 projectId={} graphBuildId={} files={} classes={} routes={} "
                            + "contains={} declaredIn={} extends={} implements={} usesTrait={} routesTo={}",
                    projectId, buildId, rows.files.size(), rows.classes.size(), rows.routes.size(),
                    rows.containsRows.size(), rows.declaredInRows.size(), rows.extendsRows.size(),
                    rows.implementsRows.size(), rows.usesTraitRows.size(), rows.routesToRows.size());
        } catch (RuntimeException e) {
            rollback(projectId, buildId);
            throw e;
        }
    }

    /**
     * 增量语义子图替换。只删除受影响文件的 File/Class/Route 节点，
     * 新行在同一事务中重新合并；未受影响语义层保持不变。
     */
    @Transactional
    public void persistIncremental(Long projectId, String graphBuildId,
                                   List<String> affectedFiles, SemanticRows rows) {
        if (projectId == null || affectedFiles == null || affectedFiles.isEmpty()) {
            return;
        }
        List<String> files = new ArrayList<String>();
        for (String file : affectedFiles) {
            if (file != null && !file.trim().isEmpty()) {
                files.add(file.replace('\\', '/'));
            }
        }
        if (files.isEmpty()) {
            return;
        }
        repository.deleteSemanticNodesByFiles(projectId, files);
        if (rows != null && !rows.isEmpty()) {
            persistRows(projectId, graphBuildId, rows);
        }
        log.info("[PHP_SAST] 增量语义图替换完成 projectId={} files={} graphBuildId={}",
                projectId, files.size(), graphBuildId);
    }

    public void cleanup(Long projectId, String graphBuildId) {
        if (projectId == null || graphBuildId == null) {
            return;
        }
        repository.cleanupSemanticLayer(projectId, graphBuildId);
        log.info("[PHP_SAST] 语义层旧代清理完成 projectId={} graphBuildId={}", projectId, graphBuildId);
    }

    public void rollback(Long projectId, String graphBuildId) {
        if (projectId == null || graphBuildId == null) {
            return;
        }
        try {
            repository.rollbackSemanticLayer(projectId, graphBuildId);
        } catch (RuntimeException ignored) {
            // 保留原始异常
        }
    }

    private void persistRows(Long projectId, String graphBuildId, SemanticRows rows) {
        String buildId = graphBuildId != null ? graphBuildId : "php-semantic:" + System.currentTimeMillis();
        stamp(rows.files, buildId);
        stamp(rows.classes, buildId);
        stamp(rows.routes, buildId);
        stamp(rows.containsRows, buildId);
        stamp(rows.declaredInRows, buildId);
        stamp(rows.extendsRows, buildId);
        stamp(rows.implementsRows, buildId);
        stamp(rows.usesTraitRows, buildId);
        stamp(rows.routesToRows, buildId);
        repository.mergeFiles(rows.files);
        repository.mergeClasses(rows.classes);
        repository.mergeRoutes(rows.routes);
        repository.mergeContains(rows.containsRows);
        repository.mergeDeclaredIn(rows.declaredInRows);
        repository.mergeExtends(rows.extendsRows);
        repository.mergeImplements(rows.implementsRows);
        repository.mergeUsesTrait(rows.usesTraitRows);
        repository.mergeRoutesTo(rows.routesToRows);
    }

    // ---------------------------------------------------------------- 数据形状

    /** 语义层行集（纯数据载体，buildRows 产物）。 */
    public static final class SemanticRows {
        public final List<Map<String, Object>> files = new ArrayList<Map<String, Object>>();
        public final List<Map<String, Object>> classes = new ArrayList<Map<String, Object>>();
        public final List<Map<String, Object>> routes = new ArrayList<Map<String, Object>>();
        public final List<Map<String, Object>> containsRows = new ArrayList<Map<String, Object>>();
        public final List<Map<String, Object>> declaredInRows = new ArrayList<Map<String, Object>>();
        public final List<Map<String, Object>> extendsRows = new ArrayList<Map<String, Object>>();
        public final List<Map<String, Object>> implementsRows = new ArrayList<Map<String, Object>>();
        public final List<Map<String, Object>> usesTraitRows = new ArrayList<Map<String, Object>>();
        public final List<Map<String, Object>> routesToRows = new ArrayList<Map<String, Object>>();

        boolean isEmpty() {
            return files.isEmpty() && classes.isEmpty() && routes.isEmpty();
        }
    }

    // ---------------------------------------------------------------- 私有工具

    private static void stamp(List<Map<String, Object>> rows, String buildId) {
        for (Map<String, Object> row : rows) {
            row.put("graphBuildId", buildId);
        }
    }

    private static Map<String, Object> edge(String fromId, String toId, String toKey) {
        Map<String, Object> row = new HashMap<String, Object>();
        row.put("classId", fromId);
        row.put(toKey, toId);
        return row;
    }

    /** 类名解析：FQCN 精确 → 短名回退（与 worker resolveStaticTarget 同向）；未命中返回 null（跳边）。 */
    private static String resolveClassId(String name, Map<String, String> byFqcn, Map<String, String> byShort) {
        String lower = name.toLowerCase(Locale.ROOT).replace('\\', '/');
        String id = byFqcn.get(lower.replace('/', '\\'));
        if (id == null) {
            id = byShort.get(shortNameLower(name));
        }
        return id;
    }

    /** logicalId "php:相对路径#符号[或 Class::method]" → 相对路径。 */
    static String relativePathOf(String logicalId) {
        if (logicalId == null || !logicalId.startsWith("php:") || logicalId.length() <= 4) {
            return null;
        }
        int hash = logicalId.indexOf('#');
        if (hash <= 4) {
            return null;
        }
        return logicalId.substring(4, hash);
    }

    /** logicalId → 声明类短名（"Class::method" 形态；file-scope 无类返回 null）。 */
    static String classNameOf(String logicalId) {
        int hash = logicalId == null ? -1 : logicalId.indexOf('#');
        if (hash < 0 || hash + 1 >= logicalId.length()) {
            return null;
        }
        String tail = logicalId.substring(hash + 1);
        int sep = tail.indexOf("::");
        return sep > 0 ? tail.substring(0, sep) : null;
    }

    /** logicalId → 尾段符号名（"Class::method" 取 method；file-scope 形态原样处理）。 */
    static String plainNameOf(String logicalId) {
        int hash = logicalId == null ? -1 : logicalId.indexOf('#');
        if (hash < 0 || hash + 1 >= logicalId.length()) {
            return null;
        }
        String tail = logicalId.substring(hash + 1);
        int sep = tail.indexOf("::");
        return sep > 0 ? tail.substring(sep + 2) : tail;
    }

    /**
     * 路由 action "Controller@method"（Controller 可为 FQCN）→ 方法 logicalId。
     * 类归属优先取 classNameByMethod（facts className 字段），logicalId 反推兜底；
     * 双轮匹配：类名全等（FQCN 尾段对 FQCN）优先，短名后缀次之。
     */
    static String resolveActionMethod(String action,
                                      Map<String, List<String>> methodsByName,
                                      Map<String, String> classNameByMethod) {
        int at = action == null ? -1 : action.indexOf('@');
        if (at <= 0 || at + 1 >= action.length()) {
            return null;
        }
        String controllerShort = shortNameLower(action.substring(0, at));
        String controllerFull = action.substring(0, at).toLowerCase(Locale.ROOT).replace('\\', '/');
        String method = action.substring(at + 1);
        List<String> candidates = methodsByName.get(method.toLowerCase(Locale.ROOT));
        if (candidates == null || candidates.isEmpty()) {
            return null;
        }
        for (int round = 0; round < 2; round++) {
            for (String logicalId : candidates) {
                String cls = classNameByMethod.get(logicalId);
                if (cls == null) {
                    cls = classNameOf(logicalId);
                }
                if (cls == null) {
                    continue;
                }
                String clsLower = cls.toLowerCase(Locale.ROOT).replace('\\', '/');
                boolean hit = round == 0
                        ? clsLower.equals(controllerFull) || shortNameLower(cls).equals(controllerShort)
                        : clsLower.endsWith(controllerShort);
                if (hit) {
                    return logicalId;
                }
            }
        }
        return null;
    }

    private static String shortNameLower(String fqcn) {
        String normalized = fqcn.replace('\\', '/');
        int slash = normalized.lastIndexOf('/');
        String shortName = slash >= 0 ? normalized.substring(slash + 1) : normalized;
        return shortName.toLowerCase(Locale.ROOT);
    }

    static String fileId(Long projectId, String path) {
        return "php-file:" + projectId + ":" + path;
    }

    static String classId(Long projectId, String fqcnLower) {
        return "php-class:" + projectId + ":" + fqcnLower.replace('/', '\\');
    }

    static String routeId(Long projectId, String framework, String httpMethod, String uri, String file, Object line) {
        return "php-route:" + projectId + ":" + framework + ":" + httpMethod + ":" + uri
                + ":" + (file.isEmpty() ? "-" : file) + ":" + (line == null ? "-" : line);
    }

    private static String text(Object value) {
        return value == null ? "" : String.valueOf(value);
    }

    private static String defaultText(String value, String fallback) {
        return value == null || value.isEmpty() ? fallback : value;
    }

    private static List<String> stringList(Object raw) {
        if (!(raw instanceof Iterable)) {
            return new ArrayList<String>();
        }
        List<String> result = new ArrayList<String>();
        for (Object item : (Iterable<?>) raw) {
            if (item != null) {
                result.add(String.valueOf(item));
            }
        }
        return result;
    }
}
