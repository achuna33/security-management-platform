package com.codeaudit.code_audit_backend.service;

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
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * TODO-152 P0 项目黑板总览聚合器：从 {@code BlackboardViewController} 拆出（控制器只留
 * 缓存/在途合并，聚合本体与事务边界收口在此）。
 * <p>
 * 相比 TODO-150 的组装路径再收敛三处热点（项目 72 实测 22.2 万链/261 万边，冷聚合 13~26s）：
 * <ul>
 *   <li>判定全量一次取回：按项目链子查询（判定表千行级），替代逐批 IN(5000)×45；</li>
 *   <li>节点饱和即停：节点数达 limit 后 in-loop 已拒绝新节点（图必然截断），继续扫后续
 *       批次只能给「已入图节点对」补 chainCount/vulnIds 统计。项目 72 去重节点 95% 集中在
 *       最早约 5% 的链上（实测全量 956 个、前 5% 链已 678 个，limit=400），饱和点落在首批
 *       内，停批可跳过约 98% 的边扫描。截断语义与原 in-loop 拒新节点一致（truncated=1）；</li>
 *   <li>漏洞清单统计解耦：chainCount 累计与首现链判定改为对全量链独立单遍累计
 *       （纯内存遍历，无查询），不随图截断失真。</li>
 * </ul>
 * 响应契约（nodes/edges/vulns/truncated/totalChains 各字段语义）不变。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class BlackboardGraphAssembler {

    private final AuditChainRepository chainRepository;
    private final AuditChainEdgeRepository edgeRepository;
    private final AuditChainVerdictRepository verdictRepository;
    private final VulnerabilityRepository vulnerabilityRepository;
    private final ObjectMapper objectMapper;

    /** TODO-150 P0：链分批大小（public 供 controller 包单测收小验证跨批边界）。 */
    public int chainBatchSize = 5000;

    /** TODO-150 P0：链数超阈值的容量告警线。 */
    private static final int CHAIN_COUNT_WARN_THRESHOLD = 100_000;

    /**
     * 项目黑板总览聚合：该项目全部链叠加为一张 DAG（节点去重）。
     * 响应：nodes（key/label/isSink/vulns）、edges（from/to/chainCount/vulnIds/verdicts）、
     * vulns 清单。只读事务保证分批读见的库状态一致。
     */
    @Transactional(readOnly = true)
    public Map<String, Object> assemble(Long projectId, int limit) {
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
        // 判定全量一次取回：项目链子查询（id 升序，同链后写覆盖先写即最新）
        Map<String, String> verdictByChainId = new HashMap<String, String>();
        for (AuditChainVerdictEntity verdict : verdictRepository.findByProjectChainsOrderByIdAsc(projectId)) {
            verdictByChainId.put(verdict.getChainId(), verdict.getVerdict());
        }
        // 漏洞清单直聚：全量链单遍累计（与图截断解耦，饱和即停后统计仍精确）——
        // chainCount 按漏洞累计，verdict 取首现链；悬空漏洞 id（force 重扫后换 id 的历史链）
        // 不在台账则跳过
        Map<Long, Integer> chainCountByVulnId = new LinkedHashMap<Long, Integer>();
        Map<Long, String> verdictByVulnId = new HashMap<Long, String>();
        for (ChainLightRow chain : chains) {
            Long vulnId = chain.getVulnerabilityId();
            if (vulnId == null || !vulnById.containsKey(vulnId)) {
                continue;
            }
            Integer count = chainCountByVulnId.get(vulnId);
            chainCountByVulnId.put(vulnId, count == null ? Integer.valueOf(1)
                    : Integer.valueOf(count.intValue() + 1));
            if (!verdictByVulnId.containsKey(vulnId)) {
                verdictByVulnId.put(vulnId, verdictByChainId.get(chain.getChainId()));
            }
        }
        // 组装去重节点与边（key→node；边按节点对聚合：chainCount/vulnIds/verdicts）
        Map<String, Map<String, Object>> nodeByKey = new LinkedHashMap<String, Map<String, Object>>();
        Set<String> sinkKeys = new LinkedHashSet<String>();
        Map<String, Map<String, Object>> edgeByPair = new LinkedHashMap<String, Map<String, Object>>();
        List<Map<String, Object>> edgeViews = new ArrayList<Map<String, Object>>();
        int truncated = 0;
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
            for (ChainLightRow chain : batch) {
                String verdict = verdictByChainId.get(chain.getChainId());
                Long vulnId = chain.getVulnerabilityId();
                Vulnerability vuln = vulnId != null ? vulnById.get(vulnId) : null;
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
            // 节点饱和即停：limit 已达且还有未扫批次——后续批次只可能给已入图节点对补统计，
            // 图本体不会再变（in-loop 拒新节点），停批省掉剩余边扫描（截断语义见类注释）
            if (nodeByKey.size() >= limit && base + batchSize < chains.size()) {
                truncated = 1;
                break;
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
        return body;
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
