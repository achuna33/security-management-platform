package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.neo4j.MethodNeo4jIds;
import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.repository.ProjectConfigRepository;
import com.codeaudit.code_audit_backend.scan.CallGraphBuildStateService;
import org.neo4j.driver.Driver;
import org.neo4j.driver.Session;
import org.neo4j.driver.Values;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Service
public class Neo4jGraphHealthService {

    private final Driver neo4jDriver;
    private final ProjectConfigRepository projectConfigRepository;

    public Neo4jGraphHealthService(Driver neo4jDriver,
                                   ProjectConfigRepository projectConfigRepository) {
        this.neo4jDriver = neo4jDriver;
        this.projectConfigRepository = projectConfigRepository;
    }

    public Map<String, Object> check(Long projectId) {
        boolean projectScoped = projectId != null;
        Map<String, Object> result = new LinkedHashMap<String, Object>();
        result.put("scope", projectScoped ? "project" : "global");
        if (projectScoped) {
            result.put("projectId", projectId);
        }

        try (Session session = neo4jDriver.session()) {
            long methodCount = count(session, methodCountCypher(projectScoped), projectId);
            long relationshipCount = count(session, relationshipCountCypher(projectScoped), projectId);
            long crossProjectRelationshipCount = count(session,
                    crossProjectRelationshipCountCypher(projectScoped), projectId);
            long duplicateMethodIdGroupCount = count(session,
                    duplicateMethodIdGroupCountCypher(projectScoped), projectId);
            long legacyMethodIdCount = count(session, legacyMethodIdCountCypher(projectScoped), projectId);
            long missingProjectIdMethodCount = count(session, missingProjectIdMethodCountCypher(), projectId);
            long isolatedMethodCount = count(session, isolatedMethodCountCypher(projectScoped), projectId);
            long pendingMethodCount = count(session, pendingMethodCountCypher(projectScoped), projectId);
            long pendingRelationshipCount = count(session,
                    pendingRelationshipCountCypher(projectScoped), projectId);

            result.put("methodCount", methodCount);
            result.put("relationshipCount", relationshipCount);
            result.put("crossProjectRelationshipCount", crossProjectRelationshipCount);
            result.put("duplicateMethodIdGroupCount", duplicateMethodIdGroupCount);
            result.put("legacyMethodIdCount", legacyMethodIdCount);
            result.put("missingProjectIdMethodCount", missingProjectIdMethodCount);
            result.put("isolatedMethodCount", isolatedMethodCount);
            result.put("pendingMethodCount", pendingMethodCount);
            result.put("pendingRelationshipCount", pendingRelationshipCount);
            String integrityStatus = resolveIntegrityStatus(
                    projectScoped,
                    methodCount,
                    crossProjectRelationshipCount,
                    duplicateMethodIdGroupCount,
                    legacyMethodIdCount,
                    missingProjectIdMethodCount,
                    isolatedMethodCount);
            List<String> warnings = buildWarnings(
                    projectScoped,
                    methodCount,
                    crossProjectRelationshipCount,
                    duplicateMethodIdGroupCount,
                    legacyMethodIdCount,
                    missingProjectIdMethodCount,
                    isolatedMethodCount);
            if (projectScoped) {
                ProjectConfig config = projectConfigRepository.findByProjectId(projectId);
                integrityStatus = applyBuildState(config, result, warnings, integrityStatus,
                        pendingMethodCount, pendingRelationshipCount);
            } else if (pendingMethodCount > 0L || pendingRelationshipCount > 0L) {
                warnings.add("存在未发布的 pending 调用图数据，可能是中断构建残留");
                integrityStatus = "error".equals(integrityStatus) ? integrityStatus : "warning";
            }
            result.put("integrityStatus", integrityStatus);
            result.put("warnings", warnings);
        }
        return result;
    }

    private long count(Session session, String cypher, Long projectId) {
        if (cypher.contains("$projectId")) {
            return session.run(cypher, Values.parameters(
                            "projectId", projectId,
                            "separator", String.valueOf(MethodNeo4jIds.SEP)))
                    .single()
                    .get("count")
                    .asLong(0L);
        }
        return session.run(cypher, Values.parameters("separator", String.valueOf(MethodNeo4jIds.SEP)))
                .single()
                .get("count")
                .asLong(0L);
    }

    static String resolveIntegrityStatus(boolean projectScoped,
                                         long methodCount,
                                         long crossProjectRelationshipCount,
                                         long duplicateMethodIdGroupCount,
                                         long legacyMethodIdCount,
                                         long missingProjectIdMethodCount,
                                         long isolatedMethodCount) {
        if (crossProjectRelationshipCount > 0L || duplicateMethodIdGroupCount > 0L) {
            return "error";
        }
        boolean emptyProjectGraph = projectScoped && methodCount == 0L;
        boolean fullyIsolatedGraph = methodCount > 0L && methodCount == isolatedMethodCount;
        if (legacyMethodIdCount > 0L || missingProjectIdMethodCount > 0L
                || emptyProjectGraph || fullyIsolatedGraph) {
            return "warning";
        }
        return "ok";
    }

    static List<String> buildWarnings(boolean projectScoped,
                                      long methodCount,
                                      long crossProjectRelationshipCount,
                                      long duplicateMethodIdGroupCount,
                                      long legacyMethodIdCount,
                                      long missingProjectIdMethodCount,
                                      long isolatedMethodCount) {
        List<String> warnings = new ArrayList<String>();
        if (duplicateMethodIdGroupCount > 0L) {
            warnings.add("存在重复 Method.id 分组，唯一性约束或启动去重需要复查");
        }
        if (crossProjectRelationshipCount > 0L) {
            warnings.add("存在跨项目或缺失项目归属的 CALLS 边，调用链可能错链");
        }
        if (legacyMethodIdCount > 0L) {
            warnings.add("存在旧版 logical ID 节点，启动迁移或历史数据归属需要复查");
        }
        if (missingProjectIdMethodCount > 0L) {
            warnings.add("存在缺失 projectId 的 Method 节点，无法安全归属到项目图");
        }
        if (projectScoped && methodCount == 0L) {
            warnings.add("当前项目没有 Method 节点，调用图可能尚未构建或已被清理");
        }
        if (methodCount > 0L && methodCount == isolatedMethodCount) {
            warnings.add("当前范围内所有 Method 节点均无 CALLS 关系，调用图可能构建不完整");
        }
        return warnings;
    }

    private static String applyBuildState(ProjectConfig config,
                                          Map<String, Object> result,
                                          List<String> warnings,
                                          String currentStatus,
                                          long pendingMethodCount,
                                          long pendingRelationshipCount) {
        String statusWithPending = currentStatus;
        if (pendingMethodCount > 0L || pendingRelationshipCount > 0L) {
            warnings.add("存在未发布的 pending 调用图数据（节点="
                    + pendingMethodCount + "，边=" + pendingRelationshipCount
                    + "），当前查询已排除本次新建数据");
            statusWithPending = "error".equals(statusWithPending) ? statusWithPending : "warning";
        }
        if (config == null) {
            return statusWithPending;
        }
        Map<String, Object> build = new LinkedHashMap<String, Object>();
        build.put("status", config.getCallGraphBuildStatus());
        build.put("buildId", config.getCallGraphBuildId());
        build.put("startedAt", dateText(config.getCallGraphBuildStartedAt()));
        build.put("finishedAt", dateText(config.getCallGraphBuildFinishedAt()));
        build.put("error", config.getCallGraphBuildError());
        result.put("callGraphBuild", build);

        String status = config.getCallGraphBuildStatus();
        if (!StringUtils.hasText(status) || CallGraphBuildStateService.STATUS_SUCCESS.equals(status)) {
            return statusWithPending;
        }
        if (CallGraphBuildStateService.STATUS_EVICTED.equals(status)) {
            warnings.add("调用图已因项目长期未使用被驱逐归档，重新扫描即可恢复");
            return statusWithPending;
        }
        if (CallGraphBuildStateService.STATUS_FAILED.equals(status)) {
            warnings.add("最近一次调用图构建失败，当前图可能仍是旧版本或半成品");
            return "error";
        }
        if (CallGraphBuildStateService.STATUS_PARTIAL.equals(status)) {
            warnings.add("最近一次调用图构建不完整，调用链可能缺少部分边");
            return "error".equals(statusWithPending) ? statusWithPending : "warning";
        }
        if (CallGraphBuildStateService.STATUS_RUNNING.equals(status)) {
            warnings.add("调用图正在构建中，当前查询结果可能仍在变化");
            return "error".equals(statusWithPending) ? statusWithPending : "warning";
        }
        warnings.add("最近一次调用图构建状态未知: " + status);
        return "error".equals(statusWithPending) ? statusWithPending : "warning";
    }

    private static String dateText(java.time.LocalDateTime value) {
        return value != null ? value.toString() : null;
    }

    static String methodCountCypher(boolean projectScoped) {
        return projectScoped
                ? "MATCH (m:Method) WHERE m.projectId = $projectId "
                + "AND coalesce(m.pendingGraphBuildNew, false) = false RETURN count(m) AS count"
                : "MATCH (m:Method) WHERE coalesce(m.pendingGraphBuildNew, false) = false "
                + "RETURN count(m) AS count";
    }

    static String relationshipCountCypher(boolean projectScoped) {
        return projectScoped
                ? "MATCH (a:Method)-[r:CALLS]->(b:Method) "
                + "WHERE a.projectId = $projectId AND b.projectId = $projectId "
                + "AND coalesce(a.pendingGraphBuildNew, false) = false "
                + "AND coalesce(b.pendingGraphBuildNew, false) = false "
                + "AND coalesce(r.pendingGraphBuildNew, false) = false RETURN count(r) AS count"
                : "MATCH (a:Method)-[r:CALLS]->(b:Method) "
                + "WHERE coalesce(a.pendingGraphBuildNew, false) = false "
                + "AND coalesce(b.pendingGraphBuildNew, false) = false "
                + "AND coalesce(r.pendingGraphBuildNew, false) = false RETURN count(r) AS count";
    }

    static String crossProjectRelationshipCountCypher(boolean projectScoped) {
        return projectScoped
                ? "MATCH (a:Method)-[r:CALLS]->(b:Method) "
                + "WHERE (a.projectId = $projectId OR b.projectId = $projectId) "
                + "AND coalesce(a.pendingGraphBuildNew, false) = false "
                + "AND coalesce(b.pendingGraphBuildNew, false) = false "
                + "AND coalesce(r.pendingGraphBuildNew, false) = false "
                + "AND (a.projectId IS NULL OR b.projectId IS NULL OR a.projectId <> b.projectId) "
                + "RETURN count(r) AS count"
                : "MATCH (a:Method)-[r:CALLS]->(b:Method) "
                + "WHERE coalesce(a.pendingGraphBuildNew, false) = false "
                + "AND coalesce(b.pendingGraphBuildNew, false) = false "
                + "AND coalesce(r.pendingGraphBuildNew, false) = false "
                + "AND (a.projectId IS NULL OR b.projectId IS NULL OR a.projectId <> b.projectId) "
                + "RETURN count(r) AS count";
    }

    static String duplicateMethodIdGroupCountCypher(boolean projectScoped) {
        return projectScoped
                ? "MATCH (m:Method) WHERE m.projectId = $projectId "
                + "AND coalesce(m.pendingGraphBuildNew, false) = false "
                + "WITH m.id AS methodId, count(*) AS c WHERE c > 1 RETURN count(*) AS count"
                : "MATCH (m:Method) WHERE coalesce(m.pendingGraphBuildNew, false) = false "
                + "WITH coalesce(toString(m.projectId), '') AS projectKey, "
                + "m.id AS methodId, count(*) AS c WHERE c > 1 RETURN count(*) AS count";
    }

    static String legacyMethodIdCountCypher(boolean projectScoped) {
        return projectScoped
                ? "MATCH (m:Method) WHERE m.projectId = $projectId "
                + "AND coalesce(m.pendingGraphBuildNew, false) = false "
                + "AND m.id IS NOT NULL AND NOT m.id CONTAINS $separator RETURN count(m) AS count"
                : "MATCH (m:Method) WHERE coalesce(m.pendingGraphBuildNew, false) = false "
                + "AND m.id IS NOT NULL "
                + "AND NOT m.id CONTAINS $separator RETURN count(m) AS count";
    }

    static String missingProjectIdMethodCountCypher() {
        return "MATCH (m:Method) "
                + "WHERE m.projectId IS NULL "
                + "AND coalesce(m.pendingGraphBuildNew, false) = false "
                + "RETURN count(m) AS count";
    }

    static String isolatedMethodCountCypher(boolean projectScoped) {
        return projectScoped
                ? "MATCH (m:Method) WHERE m.projectId = $projectId "
                + "AND coalesce(m.pendingGraphBuildNew, false) = false "
                + "AND NOT (m)-[:CALLS]-(:Method) RETURN count(m) AS count"
                : "MATCH (m:Method) WHERE coalesce(m.pendingGraphBuildNew, false) = false "
                + "AND NOT (m)-[:CALLS]-(:Method) RETURN count(m) AS count";
    }

    static String pendingMethodCountCypher(boolean projectScoped) {
        return projectScoped
                ? "MATCH (m:Method) WHERE m.projectId = $projectId "
                + "AND m.pendingGraphBuildId IS NOT NULL RETURN count(m) AS count"
                : "MATCH (m:Method) WHERE m.pendingGraphBuildId IS NOT NULL RETURN count(m) AS count";
    }

    static String pendingRelationshipCountCypher(boolean projectScoped) {
        return projectScoped
                ? "MATCH (a:Method)-[r:CALLS]->(b:Method) "
                + "WHERE a.projectId = $projectId AND b.projectId = $projectId "
                + "AND r.pendingGraphBuildId IS NOT NULL RETURN count(r) AS count"
                : "MATCH (:Method)-[r:CALLS]->(:Method) "
                + "WHERE r.pendingGraphBuildId IS NOT NULL RETURN count(r) AS count";
    }
}
