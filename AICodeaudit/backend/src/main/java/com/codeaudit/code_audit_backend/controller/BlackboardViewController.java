package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.analysis.chain.ChainNormalizer;
import com.codeaudit.code_audit_backend.analysis.chain.model.MethodRef;
import com.codeaudit.code_audit_backend.finding.VulnNumberGenerator;
import com.codeaudit.code_audit_backend.model.AuditChainVerdictEntity;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.AuditChainEdgeRepository;
import com.codeaudit.code_audit_backend.repository.AuditChainRepository;
import com.codeaudit.code_audit_backend.repository.AuditChainVerdictRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.codeaudit.code_audit_backend.repository.projection.ChainLightRow;
import com.codeaudit.code_audit_backend.repository.projection.EdgeProjectionRow;
import com.codeaudit.code_audit_backend.service.Neo4jService;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.transaction.annotation.Transactional;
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
    private final AuditChainRepository chainRepository;
    private final AuditChainEdgeRepository edgeRepository;
    private final VulnerabilityRepository vulnerabilityRepository;
    private final ObjectMapper objectMapper;

    /** TODO-150 P0：链分批大小（package-private 供单测收小验证跨批边界）。 */
    int chainBatchSize = 5000;

    /** TODO-150 P0：链数超阈值的容量告警线。 */
    private static final int CHAIN_COUNT_WARN_THRESHOLD = 100_000;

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
     * 响应：nodes（key/label/isSink/vulns）、edges（from/to/chainCount/vulnIds/verdicts）、vulns 清单。
     * <p>
     * TODO-150 P0 组装路径重写：链/边走窄列投影 + 链 id 区间分批（消除逐链查边/查判定的
     * 两次 N+1）；canonical key 按 JSON 串 memo（同一 JSON 必得同一 key，千万次解析收敛为
     * 去重节点量级）；verdict 按链实体 id 批量取最新；vulns 清单按漏洞直聚。聚合算法与
     * 响应契约不变。
     */
    @GetMapping("/project/{projectId}/graph")
    @Transactional(readOnly = true)
    public ResponseEntity<Map<String, Object>> projectGraph(@PathVariable("projectId") Long projectId,
                                                            @RequestParam(value = "limit", required = false, defaultValue = "400") int limit) {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        List<ChainLightRow> chains = chainRepository.findLightByProjectId(projectId);
        if (chains.size() > CHAIN_COUNT_WARN_THRESHOLD) {
            log.warn("黑板项目总览链数超大（projectId={}，{} 条），聚合可能耗时偏长", projectId, chains.size());
        }
        // 漏洞信息（severity/name）批量取
        Set<Long> vulnIds = new LinkedHashSet<Long>();
        for (ChainLightRow chain : chains) {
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
        // 组装去重节点与边（key→node；边按节点对聚合：chainCount/vulnIds/verdicts）——聚合状态跨批持续
        Map<String, Map<String, Object>> nodeByKey = new LinkedHashMap<String, Map<String, Object>>();
        Set<String> sinkKeys = new LinkedHashSet<String>();
        Map<String, Map<String, Object>> edgeByPair = new LinkedHashMap<String, Map<String, Object>>();
        List<Map<String, Object>> edgeViews = new ArrayList<Map<String, Object>>();
        int truncated = 0;
        // 漏洞清单直聚：chainCount 按漏洞累计，verdict 取首现链（与旧「按链生成再合并」等价——
        // 悬空漏洞 id（force 重扫后换 id 的历史链）不在台账则跳过）
        Map<Long, Integer> chainCountByVulnId = new LinkedHashMap<Long, Integer>();
        Map<Long, String> verdictByVulnId = new HashMap<Long, String>();
        // verdict 按链身份取最新（分批填充，同链 id 升序后写覆盖先写即取尾）
        Map<String, String> verdictByChainId = new HashMap<String, String>();
        // canonical key memo：JSON→canonical 是纯函数（同 JSON 必同 key）；解析失败不缓存
        //（降级 key 由 ref 列参与，同一 JSON 不保证同 ref）
        Map<String, String> canonicalByJson = new HashMap<String, String>();
        int batchSize = Math.max(1, chainBatchSize);
        for (int base = 0; base < chains.size(); base += batchSize) {
            List<ChainLightRow> batch = chains.subList(base, Math.min(base + batchSize, chains.size()));
            // 边按本批链 id [首,尾] 区间窄列拉取，再按链 id 集合过滤（区间会混入其它项目的链）
            Set<Long> batchChainEntityIds = new LinkedHashSet<Long>();
            for (ChainLightRow chain : batch) {
                batchChainEntityIds.add(chain.getId());
            }
            Map<Long, List<EdgeProjectionRow>> edgesByChain = new HashMap<Long, List<EdgeProjectionRow>>();
            for (EdgeProjectionRow edge : edgeRepository.findEdgeProjectionBetween(
                    batch.get(0).getId(), batch.get(batch.size() - 1).getId())) {
                if (!batchChainEntityIds.contains(edge.getChainEntityId())) {
                    continue;
                }
                List<EdgeProjectionRow> list = edgesByChain.get(edge.getChainEntityId());
                if (list == null) {
                    list = new ArrayList<EdgeProjectionRow>();
                    edgesByChain.put(edge.getChainEntityId(), list);
                }
                list.add(edge);
            }
            for (AuditChainVerdictEntity verdict : verdictRepository.findByChainEntityIdInOrderByIdAsc(batchChainEntityIds)) {
                verdictByChainId.put(verdict.getChainId(), verdict.getVerdict());
            }
            for (ChainLightRow chain : batch) {
                String verdict = verdictByChainId.get(chain.getChainId());
                Long vulnId = chain.getVulnerabilityId();
                Vulnerability vuln = vulnId != null ? vulnById.get(vulnId) : null;
                if (vulnId != null && vulnById.containsKey(vulnId)) {
                    Integer count = chainCountByVulnId.get(vulnId);
                    chainCountByVulnId.put(vulnId, count == null ? Integer.valueOf(1)
                            : Integer.valueOf(count.intValue() + 1));
                    if (!verdictByVulnId.containsKey(vulnId)) {
                        verdictByVulnId.put(vulnId, verdict);
                    }
                }
                List<String> keys = chainNodeKeys(chain, edgesByChain.get(chain.getId()), canonicalByJson);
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
                        node.put("isEntry", Boolean.valueOf(i == 0));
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
        }
        for (Map<String, Object> node : nodeByKey.values()) {
            node.put("isSink", Boolean.valueOf(sinkKeys.contains(node.get("key"))));
        }
        // 漏洞清单（首现链序；行数据自台账，悬空 id 不进清单）
        List<Map<String, Object>> vulnViews = new ArrayList<Map<String, Object>>();
        for (Map.Entry<Long, Integer> entry : chainCountByVulnId.entrySet()) {
            Vulnerability vuln = vulnById.get(entry.getKey());
            Map<String, Object> view = new LinkedHashMap<String, Object>();
            view.put("id", entry.getKey());
            view.put("vulnNo", resolveVulnNo(vuln));
            view.put("name", vuln != null ? vuln.getName() : null);
            view.put("severity", vuln != null ? vuln.getSeverity() : null);
            view.put("file", vuln != null ? vuln.getFile() : null);
            view.put("chainCount", entry.getValue());
            view.put("verdict", verdictByVulnId.get(entry.getKey()));
            vulnViews.add(view);
        }
        body.put("nodes", new ArrayList<Map<String, Object>>(nodeByKey.values()));
        body.put("edges", edgeViews);
        body.put("vulns", vulnViews);
        body.put("truncated", Integer.valueOf(truncated));
        body.put("totalChains", Integer.valueOf(chains.size()));
        return ResponseEntity.ok(body);
    }

    /** 链节点键序列：边投影首 from + 逐边 to；无边链回退 sink 列（与全模型路径同构）。 */
    private List<String> chainNodeKeys(ChainLightRow chain, List<EdgeProjectionRow> edges,
                                       Map<String, String> canonicalByJson) {
        List<String> keys = new ArrayList<String>();
        if (edges != null && !edges.isEmpty()) {
            EdgeProjectionRow first = edges.get(0);
            keys.add(canonicalKey(first.getFromJson(), first.getFromRef(), canonicalByJson));
            for (EdgeProjectionRow edge : edges) {
                keys.add(canonicalKey(edge.getToJson(), edge.getToRef(), canonicalByJson));
            }
        } else {
            keys.add(ChainNormalizer.canonicalMethodKey(MethodRef.builder()
                    .file(chain.getSinkFile()).method(chain.getSinkMethod()).build()));
        }
        return keys;
    }

    /** JSON→canonical key（memo 命中直取）；JSON 缺失/解析失败降级 ref 直通（toModelEdges 同语义）。 */
    private String canonicalKey(String json, String fallbackRef, Map<String, String> memo) {
        if (json == null || json.trim().isEmpty()) {
            return ChainNormalizer.canonicalMethodKey(MethodRef.builder().method(fallbackRef).build());
        }
        String cached = memo.get(json);
        if (cached != null) {
            return cached;
        }
        MethodRef ref = parseMethodRef(json);
        if (ref == null) {
            return ChainNormalizer.canonicalMethodKey(MethodRef.builder().method(fallbackRef).build());
        }
        String key = ChainNormalizer.canonicalMethodKey(ref);
        memo.put(json, key);
        return key;
    }

    private MethodRef parseMethodRef(String json) {
        try {
            return objectMapper.readValue(json, MethodRef.class);
        } catch (Exception e) {
            log.warn("黑板聚合边 JSON 反序列化失败（MethodRef），降级 ref: {}", e.getMessage());
            return null;
        }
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
