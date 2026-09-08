package com.codeaudit.code_audit_backend.scan.incremental;

import com.codeaudit.code_audit_backend.neo4j.repository.MethodRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.neo4j.driver.Driver;
import org.neo4j.driver.Session;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

@Service
@RequiredArgsConstructor
@Slf4j
public class IncrementalImpactService {

    private final MethodRepository methodRepository;
    private final Driver neo4jDriver;
    private final IncrementalScanProperties properties;

    public ImpactSet computeImpact(Long projectId, List<String> changedFiles) {
        if (projectId == null || changedFiles == null || changedFiles.isEmpty()) {
            return ImpactSet.empty();
        }

        Set<String> classNames = new HashSet<String>();
        for (String file : changedFiles) {
            String className = ArtifactPathNormalizer.toClassName(file);
            if (StringUtils.hasText(className)) {
                classNames.add(className);
            }
        }
        if (classNames.isEmpty()) {
            return new ImpactSet(Collections.<String>emptySet(), classNames);
        }

        Set<String> methodIds = new HashSet<String>();
        int callerDepth = Math.max(0, properties.getImpactCallerDepth());
        int calleeDepth = Math.max(0, properties.getImpactCalleeDepth());

        String cypher = buildImpactCypher(callerDepth, calleeDepth);

        try (Session session = neo4jDriver.session()) {
            List<org.neo4j.driver.Record> records = session.run(cypher,
                    org.neo4j.driver.Values.parameters(
                            "projectId", projectId,
                            "classNames", classNames))
                    .list();
            for (org.neo4j.driver.Record record : records) {
                String methodId = record.get("methodId").asString(null);
                if (StringUtils.hasText(methodId)) {
                    methodIds.add(methodId);
                }
            }
        } catch (Exception e) {
            log.warn("Neo4j 影响面查询失败 projectId={}，回退为类级影响集: {}", projectId, e.getMessage());
            for (String className : classNames) {
                methodIds.addAll(methodRepository.findMethodIdsByClassName(projectId, className));
            }
        }

        log.info("影响面计算完成 projectId={} changedFiles={} classes={} methods={} callerDepth={} calleeDepth={}",
                projectId, changedFiles.size(), classNames.size(), methodIds.size(),
                callerDepth, calleeDepth);
        return new ImpactSet(methodIds, classNames);
    }

    static String buildImpactCypher(int callerDepth, int calleeDepth) {
        int safeCallerDepth = Math.max(0, callerDepth);
        int safeCalleeDepth = Math.max(0, calleeDepth);
        StringBuilder where = new StringBuilder();
        where.append("m IN seeds");
        if (safeCallerDepth > 0) {
            // callers: methods that can reach a changed seed.
            where.append(" OR any(s IN seeds WHERE any(path IN [(m)-[:CALLS*1..")
                    .append(safeCallerDepth)
                    .append("]->(s) | path] WHERE ")
                    .append("all(pathNode IN nodes(path) WHERE pathNode.projectId = $projectId ")
                    .append("AND coalesce(pathNode.pendingGraphBuildNew, false) = false) ")
                    .append("AND all(rel IN relationships(path) ")
                    .append("WHERE coalesce(rel.pendingGraphBuildNew, false) = false)))");
        }
        if (safeCalleeDepth > 0) {
            // callees: methods reached from a changed seed.
            where.append(" OR any(s IN seeds WHERE any(path IN [(s)-[:CALLS*1..")
                    .append(safeCalleeDepth)
                    .append("]->(m) | path] WHERE ")
                    .append("all(pathNode IN nodes(path) WHERE pathNode.projectId = $projectId ")
                    .append("AND coalesce(pathNode.pendingGraphBuildNew, false) = false) ")
                    .append("AND all(rel IN relationships(path) ")
                    .append("WHERE coalesce(rel.pendingGraphBuildNew, false) = false)))");
        }
        return "MATCH (seed:Method) " +
                "WHERE seed.projectId = $projectId " +
                "AND coalesce(seed.pendingGraphBuildNew, false) = false " +
                "AND any(className IN $classNames " +
                "WHERE seed.className = className " +
                "OR seed.className STARTS WITH (className + '$')) " +
                "WITH collect(seed) AS seeds " +
                "MATCH (m:Method) " +
                "WHERE m.projectId = $projectId " +
                "AND coalesce(m.pendingGraphBuildNew, false) = false " +
                "AND (" + where.toString() + ") " +
                "RETURN DISTINCT m.id AS methodId";
    }

    public static final class ImpactSet {
        private final Set<String> methodIds;
        private final Set<String> classNames;

        public ImpactSet(Set<String> methodIds, Set<String> classNames) {
            this.methodIds = methodIds;
            this.classNames = classNames;
        }

        public static ImpactSet empty() {
            return new ImpactSet(Collections.<String>emptySet(), Collections.<String>emptySet());
        }

        public Set<String> getMethodIds() {
            return methodIds;
        }

        public Set<String> getClassNames() {
            return classNames;
        }
    }
}
