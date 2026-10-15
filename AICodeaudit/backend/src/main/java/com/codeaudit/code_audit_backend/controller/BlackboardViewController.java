package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.analysis.chain.ChainNormalizer;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChainEdge;
import com.codeaudit.code_audit_backend.analysis.chain.model.ChainVerdict;
import com.codeaudit.code_audit_backend.analysis.chain.store.AuditChainStoreService;
import com.codeaudit.code_audit_backend.finding.VulnNumberGenerator;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.AuditChainVerdictRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.codeaudit.code_audit_backend.service.Neo4jService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * TODO-095 黑板可视化（零门槛入口）——只读聚合端点。
 * <p>
 * 摘要口径：∪ 图是世界模型（跨项目），按全局统计——边来源分布（SAST_SEEDED/LEGACY/
 * LLM_PROPOSED/未标）、入口数、链级判定分布。Cypher 全部为本类常量，天然过
 * {@code CypherQueryValidator.assertReadOnly} 只读护栏；图服务缺席时图侧字段归零、
 * 判定计数仍返回（摘要行部分降级而非整体失败）。
 * <p>
 * 项目总览（graph）：以黑板为中心看全部漏洞——项目所有链叠加为一张 DAG，
 * 节点去重后按角色标注（入口/sink=漏洞位），附 verdict 与严重度。
 */
@Slf4j
@RestController
@RequestMapping("/api/blackboard")
@RequiredArgsConstructor
public class BlackboardViewController {

    private static final String EDGE_ORIGIN_DIST =
            "MATCH ()-[r:CALLS]->() RETURN r.origin AS origin, r.engine AS engine, count(r) AS edges ORDER BY edges DESC";
    private static final String ENTRY_COUNT =
            "MATCH (e:EntryPoint) RETURN count(e) AS total";
    private static final String METHOD_COUNT =
            "MATCH (m:Method) RETURN count(m) AS total";

    private final Neo4jService neo4jService;
    private final AuditChainVerdictRepository verdictRepository;
    private final AuditChainStoreService auditChainStoreService;
    private final VulnerabilityRepository vulnerabilityRepository;

    @GetMapping("/summary")
    public ResponseEntity<Map<String, Object>> summary() {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        Map<String, Long> byOrigin = new LinkedHashMap<String, Long>();
        long totalEdges = 0;
        long methods = 0;
        long entryPoints = 0;
        try {
            List<Map<String, Object>> rows = neo4jService.executeQuery(EDGE_ORIGIN_DIST);
            if (rows != null) {
                for (Map<String, Object> row : rows) {
                    String origin = row.get("origin") == null ? "UNMARKED" : String.valueOf(row.get("origin"));
                    String engine = row.get("engine") == null ? null : String.valueOf(row.get("engine"));
                    // 迁移存量边 origin 同为 SAST_SEEDED（engine=LEGACY）——按 engine 拆出，
                    // 让「引擎新落的边」与「迁移存量」在摘要里可区分
                    String key = "SAST_SEEDED".equals(origin) && "LEGACY".equals(engine) ? "LEGACY" : origin;
                    long edges = row.get("edges") instanceof Number ? ((Number) row.get("edges")).longValue() : 0;
                    byOrigin.merge(key, Long.valueOf(edges), Long::sum);
                    totalEdges += edges;
                }
            }
            methods = scalarCount(neo4jService.executeQuery(METHOD_COUNT));
            entryPoints = scalarCount(neo4jService.executeQuery(ENTRY_COUNT));
        } catch (Exception e) {
            log.warn("黑板摘要图侧统计失败（降级为零值）: {}", e.getMessage());
        }
        Map<String, Long> verdicts = new LinkedHashMap<String, Long>();
        try {
            for (AuditChainVerdictRepository.VerdictCount row : verdictRepository.countByVerdict()) {
                verdicts.put(row.getVerdict() == null ? "UNKNOWN" : row.getVerdict(),
                        row.getTotal() == null ? 0L : row.getTotal());
            }
        } catch (Exception e) {
            log.warn("黑板摘要判定统计失败（降级为零值）: {}", e.getMessage());
        }
        body.put("methods", Long.valueOf(methods));
        body.put("edges", Long.valueOf(totalEdges));
        body.put("byOrigin", byOrigin);
        body.put("entryPoints", Long.valueOf(entryPoints));
        body.put("verdicts", verdicts);
        return ResponseEntity.ok(body);
    }

    private static long scalarCount(List<Map<String, Object>> rows) {
        if (rows == null || rows.isEmpty()) {
            return 0;
        }
        Object value = rows.get(0).get("total");
        return value instanceof Number ? ((Number) value).longValue() : 0;
    }

    /**
     * TODO-095 项目黑板总览：该项目全部链叠加为一张 DAG（节点去重）。
     * 响应：nodes（key/label/isSink/vulns）、edges（from/to/chainId/verdict/vulnId）、vulns 清单。
     */
    @GetMapping("/project/{projectId}/graph")
    public ResponseEntity<Map<String, Object>> projectGraph(@PathVariable("projectId") Long projectId,
                                                            @RequestParam(value = "limit", required = false, defaultValue = "400") int limit) {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        List<AuditChain> chains = auditChainStoreService.findByProjectId(projectId);
        // 漏洞信息（severity/name）批量取
        Set<Long> vulnIds = new LinkedHashSet<Long>();
        for (AuditChain chain : chains) {
            if (chain.getVulnerabilityId() != null) {
                vulnIds.add(chain.getVulnerabilityId());
            }
        }
        Map<Long, Vulnerability> vulnById = new HashMap<Long, Vulnerability>();
        if (!vulnIds.isEmpty()) {
            for (Vulnerability v : vulnerabilityRepository.findAllById(vulnIds)) {
                vulnById.put(v.getId(), v);
            }
        }
        // verdict 按 chainId（取最新一条）
        Map<String, String> verdictByChainId = new HashMap<String, String>();
        for (AuditChain chain : chains) {
            List<ChainVerdict> verdicts = auditChainStoreService.findVerdictsByChainId(chain.getChainId());
            if (!verdicts.isEmpty()) {
                Object latest = verdicts.get(verdicts.size() - 1).getVerdict();
                verdictByChainId.put(chain.getChainId(), latest == null ? null : String.valueOf(latest));
            }
        }
        // 组装去重节点与边（key→node；边带链上下文，同节点对多链保留多条——前端按需聚合）
        Map<String, Map<String, Object>> nodeByKey = new LinkedHashMap<String, Map<String, Object>>();
        Set<String> sinkKeys = new LinkedHashSet<String>();
        // 边按节点对聚合（同节点对多链合并：chainCount/vulnIds/verdicts）——1635 链聚合后仅数十边
        Map<String, Map<String, Object>> edgeByPair = new LinkedHashMap<String, Map<String, Object>>();
        List<Map<String, Object>> edgeViews = new ArrayList<Map<String, Object>>();
        int truncated = 0;
        for (AuditChain chain : chains) {
            String verdict = verdictByChainId.get(chain.getChainId());
            Long vulnId = chain.getVulnerabilityId();
            Vulnerability vuln = vulnId != null ? vulnById.get(vulnId) : null;
            List<String> keys = chainNodeKeys(chain);
            if (keys.isEmpty()) {
                continue;
            }
            sinkKeys.add(keys.get(keys.size() - 1));
            for (int i = 0; i < keys.size(); i++) {
                String key = keys.get(i);
                Map<String, Object> node = nodeByKey.get(key);
                if (node == null) {
                    if (nodeByKey.size() >= limit) {
                        truncated = 1;
                        continue;
                    }
                    node = new LinkedHashMap<String, Object>();
                    node.put("key", key);
                    node.put("label", shortLabel(key));
                    node.put("isEntry", i == 0);
                    node.put("vulns", new ArrayList<Map<String, Object>>());
                    nodeByKey.put(key, node);
                }
                if (i == keys.size() - 1 && vulnId != null && vuln != null) {
                    @SuppressWarnings("unchecked")
                    List<Map<String, Object>> vulns = (List<Map<String, Object>>) node.get("vulns");
                    Map<String, Object> ref = new LinkedHashMap<String, Object>();
                    ref.put("id", vulnId);
                    ref.put("severity", vuln.getSeverity());
                    ref.put("name", vuln.getName());
                    ref.put("verdict", verdict);
                    vulns.add(ref);
                }
            }
            for (int i = 0; i + 1 < keys.size(); i++) {
                if (nodeByKey.containsKey(keys.get(i)) && nodeByKey.containsKey(keys.get(i + 1))) {
                    String pairKey = keys.get(i) + "\u0001" + keys.get(i + 1);
                    Map<String, Object> edge = edgeByPair.get(pairKey);
                    if (edge == null) {
                        edge = new LinkedHashMap<String, Object>();
                        edge.put("from", keys.get(i));
                        edge.put("to", keys.get(i + 1));
                        edge.put("chainCount", Integer.valueOf(1));
                        edge.put("vulnIds", new LinkedHashSet<Long>());
                        edge.put("verdicts", new LinkedHashSet<String>());
                        edgeByPair.put(pairKey, edge);
                        edgeViews.add(edge);
                    } else {
                        edge.put("chainCount", Integer.valueOf(((Integer) edge.get("chainCount")).intValue() + 1));
                    }
                    if (vulnId != null) {
                        @SuppressWarnings("unchecked")
                        Set<Long> ids = (Set<Long>) edge.get("vulnIds");
                        ids.add(vulnId);
                    }
                    if (verdict != null) {
                        @SuppressWarnings("unchecked")
                        Set<String> vs = (Set<String>) edge.get("verdicts");
                        vs.add(verdict);
                    }
                }
            }
        }
        for (Map<String, Object> node : nodeByKey.values()) {
            node.put("isSink", sinkKeys.contains(node.get("key")));
        }
        // 漏洞清单（有链的；漏洞行已不存在的历史链 id 跳过——force 重扫会换 id）
        List<Map<String, Object>> vulnViews = new ArrayList<Map<String, Object>>();
        for (AuditChain chain : chains) {
            Long vulnId = chain.getVulnerabilityId();
            if (vulnId == null || !vulnById.containsKey(vulnId)) {
                continue;
            }
            Vulnerability vuln = vulnById.get(vulnId);
            Map<String, Object> view = new LinkedHashMap<String, Object>();
            view.put("id", vulnId);
            view.put("vulnNo", resolveVulnNo(vuln));
            view.put("name", vuln != null ? vuln.getName() : null);
            view.put("severity", vuln != null ? vuln.getSeverity() : null);
            view.put("file", vuln != null ? vuln.getFile() : null);
            view.put("chainCount", Integer.valueOf(1));
            view.put("verdict", verdictByChainId.get(chain.getChainId()));
            vulnViews.add(view);
        }
        // 合并同漏洞多链计数
        Map<Long, Map<String, Object>> merged = new LinkedHashMap<Long, Map<String, Object>>();
        for (Map<String, Object> view : vulnViews) {
            Long id = (Long) view.get("id");
            Map<String, Object> existing = merged.get(id);
            if (existing == null) {
                merged.put(id, view);
            } else {
                existing.put("chainCount", Integer.valueOf(((Integer) existing.get("chainCount")).intValue() + 1));
            }
        }
        body.put("nodes", new ArrayList<Map<String, Object>>(nodeByKey.values()));
        body.put("edges", edgeViews);
        body.put("vulns", new ArrayList<Map<String, Object>>(merged.values()));
        body.put("truncated", Integer.valueOf(truncated));
        body.put("totalChains", Integer.valueOf(chains.size()));
        return ResponseEntity.ok(body);
    }

    private static List<String> chainNodeKeys(AuditChain chain) {
        List<String> keys = new ArrayList<String>();
        if (chain.getEdges() != null && !chain.getEdges().isEmpty()) {
            AuditChainEdge first = chain.getEdges().get(0);
            keys.add(ChainNormalizer.canonicalMethodKey(first.getFrom()));
            for (AuditChainEdge edge : chain.getEdges()) {
                keys.add(ChainNormalizer.canonicalMethodKey(edge.getTo()));
            }
        } else if (chain.getSink() != null) {
            keys.add(ChainNormalizer.canonicalMethodKey(chain.getSink()));
        }
        return keys;
    }

    /** 统一漏洞编号（AVUL-{KIND}-{8位findingId}）——与 VulnerabilityServiceImpl 同一确定性规则，台账行缺失也可推算。 */
    private static String resolveVulnNo(Vulnerability vuln) {
        if (vuln == null || vuln.getFindingId() == null) {
            return null;
        }
        return VulnNumberGenerator.format(VulnNumberGenerator.normalizeKind(vuln.getType()), vuln.getFindingId());
    }

    /** 节点短标签：取 # 后方法名（含类名末段）。 */
    private static String shortLabel(String key) {
        if (key == null) {
            return "?";
        }
        int hash = key.indexOf('#');
        String method = hash >= 0 ? key.substring(hash + 1) : key;
        int paren = method.indexOf('(');
        String name = paren >= 0 ? method.substring(0, paren) : method;
        // 类名末段前缀（php:app/.../Crud.php#del → Crud.del）
        String prefix = "";
        if (hash >= 0) {
            String path = key.substring(0, hash);
            int slash = Math.max(path.lastIndexOf('/'), path.lastIndexOf('\\'));
            String file = slash >= 0 ? path.substring(slash + 1) : path;
            int dot = file.lastIndexOf('.');
            if (dot > 0) {
                prefix = file.substring(0, dot) + ".";
            }
        }
        String label = prefix + name;
        return label.length() > 40 ? label.substring(label.length() - 40) : label;
    }
}
