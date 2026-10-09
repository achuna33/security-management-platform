package com.codeaudit.code_audit_backend.analysis.chain.graph;

import com.codeaudit.code_audit_backend.service.Neo4jService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * S3/TODO-071：溯源边写入器——SAST 边带来源物化入 ∪ 图（幂等 MERGE，属性只补不覆盖）。
 * 边属性：origin=SAST_SEEDED / engine / ruleVersion / heuristic（接口桥/反射启发式标记）。
 * finding 污点链的边即使与启发式图冲突也落 SAST_SEEDED 边（图允许平行语义边）。
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class UnionGraphEdgeWriter {

    /**
     * 节点合并策略（零重复保证）：按 logicalId 合并——与存量图（:Method {id, logicalId}）
     * 同一节点命中，绝不产生平行节点（候选服务零回归的结构前提）；key（S1 canonical，
     * logicalId 形态与存量完全一致）在命中时回填、新建时写入。边按节点对 MERGE，
     * 存量边会被溯源属性补齐（只补不覆盖）。
     */
    private static final String MERGE_EDGE_CYPHER =
            "MERGE (to:Method {logicalId: $toKey}) "
                    + "ON CREATE SET to.key = $toKey "
                    + "ON MATCH SET to.key = coalesce(to.key, $toKey) "
                    + "MERGE (from:Method {logicalId: $fromKey}) "
                    + "ON CREATE SET from.key = $fromKey "
                    + "ON MATCH SET from.key = coalesce(from.key, $fromKey) "
                    + "MERGE (from)-[r:CALLS]->(to) "
                    + "ON CREATE SET r.origin = $origin, r.engine = $engine, "
                    + "r.ruleVersion = $ruleVersion, r.heuristic = $heuristic, "
                    + "r.kind = $kind, r.createdAt = timestamp() "
                    + "ON MATCH SET r.origin = coalesce(r.origin, $origin), "
                    + "r.engine = coalesce(r.engine, $engine), "
                    + "r.ruleVersion = coalesce(r.ruleVersion, $ruleVersion), "
                    + "r.heuristic = coalesce(r.heuristic, $heuristic), "
                    + "r.kind = coalesce(r.kind, $kind)";

    private static final String MERGE_ENTRY_CYPHER =
            "MERGE (m:Method {logicalId: $key}) "
                    + "ON CREATE SET m.key = $key "
                    + "ON MATCH SET m.key = coalesce(m.key, $key) "
                    + "MERGE (e:EntryPoint {type: $type, ref: $ref}) "
                    + "MERGE (e)-[:EXPOSES]->(m)";

    private final Neo4jService neo4jService;

    /** 写一条溯源边（幂等）。 */
    public void writeEdge(String fromKey, String toKey, String kind, String engine,
                          String ruleVersion, boolean heuristic) {
        writeEdges(java.util.Collections.singletonList(
                EdgeSpec.of(fromKey, toKey, kind, engine, ruleVersion, heuristic)));
    }

    /**
     * S4/TODO-072：LLM 提议边入图——origin=LLM_PROPOSED 携带证据 JSON（file:line + 片段哈希），
     * 仅在 EdgeEvidenceVerifier 判 VERIFIED 后调用；证据有值时刷新（coalesce 方向：新值优先）。
     */
    public void writeProposedEdge(String fromKey, String toKey, String kind,
                                   String engine, String ruleVersion, String evidenceJson) {
        if (!StringUtils.hasText(fromKey) || !StringUtils.hasText(toKey) || neo4jService == null) {
            return;
        }
        Map<String, Object> params = new LinkedHashMap<String, Object>();
        params.put("toKey", toKey);
        params.put("fromKey", fromKey);
        params.put("origin", "LLM_PROPOSED");
        params.put("engine", engine);
        params.put("ruleVersion", ruleVersion);
        params.put("heuristic", Boolean.FALSE);
        params.put("kind", StringUtils.hasText(kind) ? kind : "UNKNOWN");
        params.put("evidenceJson", StringUtils.hasText(evidenceJson) ? evidenceJson : null);
        try {
            neo4jService.executeMergeWrite(
                    "MERGE (to:Method {logicalId: $toKey}) "
                            + "ON CREATE SET to.key = $toKey "
                            + "ON MATCH SET to.key = coalesce(to.key, $toKey) "
                            + "MERGE (from:Method {logicalId: $fromKey}) "
                            + "ON CREATE SET from.key = $fromKey "
                            + "ON MATCH SET from.key = coalesce(from.key, $fromKey) "
                            + "MERGE (from)-[r:CALLS]->(to) "
                            + "ON CREATE SET r.origin = $origin, r.engine = $engine, "
                            + "r.ruleVersion = $ruleVersion, r.kind = $kind, "
                            + "r.heuristic = $heuristic, r.evidenceJson = $evidenceJson, "
                            + "r.createdAt = timestamp() "
                            + "ON MATCH SET r.origin = CASE WHEN r.origin = 'SAST_SEEDED' THEN r.origin ELSE $origin END, "
                            + "r.evidenceJson = coalesce($evidenceJson, r.evidenceJson), "
                            + "r.kind = coalesce(r.kind, $kind)",
                    params);
        } catch (Exception e) {
            log.warn("LLM 提议边入图失败（跳过）{}->{}: {}", fromKey, toKey, e.getMessage());
        }
    }

    public void writeEdges(List<EdgeSpec> specs) {
        if (specs == null || specs.isEmpty() || neo4jService == null) {
            return;
        }
        for (EdgeSpec spec : specs) {
            if (!StringUtils.hasText(spec.getFromKey()) || !StringUtils.hasText(spec.getToKey())) {
                continue;
            }
            Map<String, Object> params = new LinkedHashMap<String, Object>();
            params.put("toKey", spec.getToKey());
            params.put("fromKey", spec.getFromKey());
            params.put("origin", "SAST_SEEDED");
            params.put("engine", spec.getEngine());
            params.put("ruleVersion", spec.getRuleVersion());
            params.put("heuristic", Boolean.valueOf(spec.isHeuristic()));
            params.put("kind", StringUtils.hasText(spec.getKind()) ? spec.getKind() : "UNKNOWN");
            try {
                neo4jService.executeMergeWrite(MERGE_EDGE_CYPHER, params);
            } catch (Exception e) {
                log.warn("∪ 图边写入失败（跳过）{}->{}: {}", spec.getFromKey(), spec.getToKey(), e.getMessage());
            }
        }
    }

    /** 写入口暴露关系（幂等）。 */
    public void writeEntry(String methodKey, String entryType, String ref) {
        if (!StringUtils.hasText(methodKey) || !StringUtils.hasText(entryType) || neo4jService == null) {
            return;
        }
        Map<String, Object> params = new HashMap<String, Object>();
        params.put("key", methodKey);
        params.put("type", entryType);
        params.put("ref", StringUtils.hasText(ref) ? ref : methodKey);
        try {
            neo4jService.executeMergeWrite(MERGE_ENTRY_CYPHER, params);
        } catch (Exception e) {
            log.warn("∪ 图入口写入失败（跳过）{}: {}", methodKey, e.getMessage());
        }
    }

    @lombok.Value
    @lombok.Builder(buildMethodName = "build")
    public static class EdgeSpec {
        String fromKey;
        String toKey;
        String kind;
        String engine;
        String ruleVersion;
        boolean heuristic;

        public static EdgeSpec of(String fromKey, String toKey, String kind, String engine,
                                  String ruleVersion, boolean heuristic) {
            return EdgeSpec.builder()
                    .fromKey(fromKey).toKey(toKey).kind(kind).engine(engine)
                    .ruleVersion(ruleVersion).heuristic(heuristic).build();
        }
    }
}
