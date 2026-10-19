package com.codeaudit.code_audit_backend.controller;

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
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentMatchers;
import org.springframework.http.ResponseEntity;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * TODO-150 P0 项目黑板总览聚合重写的语义回归：
 * <ul>
 *   <li>期望值为重写前旧实现（AuditChainStoreService 全模型 + 逐链 verdict）锁定的
 *       输出快照——节点去重/边按节点对聚合（chainCount/vulnIds/verdicts）/verdict 取
 *       最新/漏洞清单按链生成再合并（首现链 verdict、chainCount 累计）逐字段对齐；</li>
 *   <li>分批与区间混入过滤：链 id 区间会扫到其它项目的链，必须按批内链 id 集合剔除，
 *       且同一链的边不得跨批拆断；</li>
 *   <li>JSON 缺失/损坏降级 ref（toModelEdges 同语义）与无边链 sink 回退。</li>
 * </ul>
 */
class BlackboardViewControllerGraphTest {

    /** MethodRef JSON（canonical key：file 小写 + 参数短名折叠）。 */
    private static final String J_HANDLE = "{\"file\":\"Controller.php\",\"method\":\"handle\"}";
    private static final String J_EXEC = "{\"file\":\"Service.php\",\"method\":\"exec\",\"paramTypes\":[\"java.lang.String\"]}";
    private static final String J_QUERY = "{\"file\":\"Sink.php\",\"method\":\"query\",\"paramTypes\":[\"java.lang.String\"]}";
    private static final String J_UPDATE = "{\"file\":\"Sink.php\",\"method\":\"update\"}";
    private static final String K_HANDLE = "controller.php#handle";
    private static final String K_EXEC = "service.php#exec(String)";
    private static final String K_QUERY = "sink.php#query(String)";
    private static final String K_UPDATE = "sink.php#update";

    private AuditChainRepository chainRepository;
    private AuditChainEdgeRepository edgeRepository;
    private AuditChainVerdictRepository verdictRepository;
    private VulnerabilityRepository vulnerabilityRepository;
    private BlackboardViewController controller;

    @BeforeEach
    void setUp() {
        chainRepository = mock(AuditChainRepository.class);
        edgeRepository = mock(AuditChainEdgeRepository.class);
        verdictRepository = mock(AuditChainVerdictRepository.class);
        vulnerabilityRepository = mock(VulnerabilityRepository.class);
        controller = new BlackboardViewController(
                mock(Neo4jService.class), verdictRepository, chainRepository, edgeRepository,
                vulnerabilityRepository, new ObjectMapper());
    }

    // ------------------------------------------------------------------
    // 数据工厂
    // ------------------------------------------------------------------

    private static ChainLightRow chain(long id, String chainId, Long vulnId, String sinkFile, String sinkMethod) {
        return new ChainLightRow(id, chainId, vulnId, sinkFile, sinkMethod);
    }

    private static EdgeProjectionRow edge(long chainId, int seq, String fromJson, String toJson,
                                          String fromRef, String toRef) {
        return new EdgeProjectionRow(chainId, seq, fromJson, toJson, fromRef, toRef);
    }

    private static AuditChainVerdictEntity verdict(long id, long chainEntityId, String chainId, String verdict) {
        AuditChainVerdictEntity entity = new AuditChainVerdictEntity();
        entity.setId(id);
        entity.setChainEntityId(chainEntityId);
        entity.setChainId(chainId);
        entity.setVerdict(verdict);
        return entity;
    }

    private static Vulnerability vuln(long id, String name, String severity, String file, long findingId) {
        Vulnerability v = new Vulnerability();
        v.setId(id);
        v.setName(name);
        v.setSeverity(severity);
        v.setFile(file);
        v.setType("SAST");
        v.setFindingId(findingId);
        return v;
    }

    /** 标准数据集：无边链 + 两条共享中段的链 + 悬挂漏洞 id 的链。 */
    private List<ChainLightRow> standardChains() {
        return Arrays.asList(
                chain(1L, "cA", 100L, "SinkA.php", "danger"),
                chain(2L, "cB", 101L, null, null),
                chain(3L, "cC", 999L, null, null),
                chain(4L, "cD", 101L, null, null));
    }

    private List<EdgeProjectionRow> standardEdges() {
        return Arrays.asList(
                edge(2L, 0, J_HANDLE, J_EXEC, "r1", "r2"),
                edge(2L, 1, J_EXEC, J_QUERY, "r2", "r3"),
                edge(3L, 0, J_HANDLE, J_EXEC, "r1", "r2"),
                edge(3L, 1, J_EXEC, J_UPDATE, "r2", "r4"),
                edge(4L, 0, J_HANDLE, J_EXEC, "r1", "r2"),
                edge(4L, 1, J_EXEC, J_QUERY, "r2", "r3"));
    }

    private List<AuditChainVerdictEntity> standardVerdicts() {
        // cB 两轮判定（id 升序）——批量归并取尾即最新 REFUTED
        return Arrays.asList(
                verdict(1L, 2L, "cB", "INCONCLUSIVE"),
                verdict(2L, 2L, "cB", "REFUTED"),
                verdict(3L, 3L, "cC", "CONFIRMED"));
    }

    private void stubStandard() {
        when(chainRepository.findLightByProjectId(72L)).thenReturn(standardChains());
        when(edgeRepository.findEdgeProjectionBetween(any(Long.class), any(Long.class)))
                .thenReturn(standardEdges());
        when(verdictRepository.findByChainEntityIdInOrderByIdAsc(anyCollection()))
                .thenReturn(standardVerdicts());
        when(vulnerabilityRepository.findAllById(any())).thenReturn(Arrays.asList(
                vuln(100L, "SQL注入", "HIGH", "a.php", 12345L),
                vuln(101L, "反射XSS", "CRITICAL", "b.php", 23456L)));
    }

    // ------------------------------------------------------------------
    // 用例
    // ------------------------------------------------------------------

    @Test
    @SuppressWarnings("unchecked")
    void multiChainGraphMatchesLegacySnapshot() {
        stubStandard();
        ResponseEntity<Map<String, Object>> response = controller.projectGraph(72L, 400);
        Map<String, Object> body = response.getBody();

        assertEquals(Integer.valueOf(4), body.get("totalChains"));
        assertEquals(Integer.valueOf(0), body.get("truncated"));

        List<Map<String, Object>> nodes = (List<Map<String, Object>>) body.get("nodes");
        assertEquals(5, nodes.size());
        Map<String, Map<String, Object>> nodeByKey = new java.util.LinkedHashMap<String, Map<String, Object>>();
        for (Map<String, Object> node : nodes) {
            nodeByKey.put((String) node.get("key"), node);
        }

        // 无边链：sink 回退列生成节点，isEntry 且 isSink，漏洞 ref 挂载
        Map<String, Object> sinkA = nodeByKey.get("sinka.php#danger");
        assertEquals("sinka.danger", sinkA.get("label"));
        assertEquals(Boolean.TRUE, sinkA.get("isEntry"));
        assertEquals(Boolean.TRUE, sinkA.get("isSink"));
        List<Map<String, Object>> sinkAVulns = (List<Map<String, Object>>) sinkA.get("vulns");
        assertEquals(1, sinkAVulns.size());
        assertEquals(Long.valueOf(100L), sinkAVulns.get(0).get("id"));
        assertEquals("HIGH", sinkAVulns.get(0).get("severity"));
        assertNull(sinkAVulns.get(0).get("verdict"));

        // 共享链路段：入口只建一次
        Map<String, Object> entry = nodeByKey.get(K_HANDLE);
        assertEquals(Boolean.TRUE, entry.get("isEntry"));
        assertEquals(Boolean.FALSE, entry.get("isSink"));
        assertEquals(0, ((List<Map<String, Object>>) entry.get("vulns")).size());
        assertEquals(Boolean.FALSE, nodeByKey.get(K_EXEC).get("isSink"));

        // sink 节点：两条同漏洞链各 append 一次 ref（不去重，ref 带各自链的判定——旧语义）
        Map<String, Object> query = nodeByKey.get(K_QUERY);
        assertEquals(Boolean.TRUE, query.get("isSink"));
        List<Map<String, Object>> queryVulns = (List<Map<String, Object>>) query.get("vulns");
        assertEquals(2, queryVulns.size());
        assertEquals(Long.valueOf(101L), queryVulns.get(0).get("id"));
        assertEquals("REFUTED", queryVulns.get(0).get("verdict"));
        assertNull(queryVulns.get(1).get("verdict"));

        // 悬挂漏洞 id 的 sink：节点照建、ref 不挂
        Map<String, Object> update = nodeByKey.get(K_UPDATE);
        assertEquals(Boolean.TRUE, update.get("isSink"));
        assertEquals(0, ((List<Map<String, Object>>) update.get("vulns")).size());

        // 边按节点对聚合：chainCount/vulnIds/verdicts
        List<Map<String, Object>> edges = (List<Map<String, Object>>) body.get("edges");
        assertEquals(3, edges.size());
        Map<String, Map<String, Object>> edgeByPair = new java.util.LinkedHashMap<String, Map<String, Object>>();
        for (Map<String, Object> e : edges) {
            edgeByPair.put(e.get("from") + "->" + e.get("to"), e);
        }
        Map<String, Object> handleExec = edgeByPair.get(K_HANDLE + "->" + K_EXEC);
        assertEquals(Integer.valueOf(3), handleExec.get("chainCount"));
        assertEquals(new LinkedHashSet<Long>(Arrays.asList(101L, 999L)), handleExec.get("vulnIds"));
        assertEquals(new LinkedHashSet<String>(Arrays.asList("REFUTED", "CONFIRMED")), handleExec.get("verdicts"));
        Map<String, Object> execQuery = edgeByPair.get(K_EXEC + "->" + K_QUERY);
        assertEquals(Integer.valueOf(2), execQuery.get("chainCount"));
        assertEquals(new LinkedHashSet<Long>(Collections.singletonList(101L)), execQuery.get("vulnIds"));
        Map<String, Object> execUpdate = edgeByPair.get(K_EXEC + "->" + K_UPDATE);
        assertEquals(Integer.valueOf(1), execUpdate.get("chainCount"));
        assertEquals(new LinkedHashSet<Long>(Collections.singletonList(999L)), execUpdate.get("vulnIds"));

        // 漏洞清单：chainCount 直聚、verdict 取首现链（cB 最新 REFUTED）、悬挂 id 不进清单
        List<Map<String, Object>> vulns = (List<Map<String, Object>>) body.get("vulns");
        assertEquals(2, vulns.size());
        assertEquals(Long.valueOf(100L), vulns.get(0).get("id"));
        assertEquals(Integer.valueOf(1), vulns.get(0).get("chainCount"));
        assertNull(vulns.get(0).get("verdict"));
        assertEquals(VulnNumberGenerator.format("SAST", 12345L), vulns.get(0).get("vulnNo"));
        assertEquals(Long.valueOf(101L), vulns.get(1).get("id"));
        assertEquals(Integer.valueOf(2), vulns.get(1).get("chainCount"));
        assertEquals("REFUTED", vulns.get(1).get("verdict"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void batchingKeepsChainsIntactAndFiltersForeignProjectRows() {
        stubStandard();
        controller.chainBatchSize = 2; // 4 链切 2 批：[1,2]、[3,4]
        // 批 1 区间 [1,2] 混入其它项目链 99 的边；批 2 区间 [3,4] 干净
        List<EdgeProjectionRow> batch1 = new ArrayList<EdgeProjectionRow>(standardEdges());
        batch1.add(edge(99L, 0, J_HANDLE, "{\"file\":\"Foreign.php\",\"method\":\"x\"}", "f1", "f2"));
        when(edgeRepository.findEdgeProjectionBetween(1L, 2L)).thenReturn(batch1);
        when(edgeRepository.findEdgeProjectionBetween(3L, 4L)).thenReturn(Arrays.asList(
                standardEdges().get(2), standardEdges().get(3),
                standardEdges().get(4), standardEdges().get(5)));

        ResponseEntity<Map<String, Object>> response = controller.projectGraph(72L, 400);
        Map<String, Object> body = response.getBody();

        verify(edgeRepository).findEdgeProjectionBetween(1L, 2L);
        verify(edgeRepository).findEdgeProjectionBetween(3L, 4L);
        // 与单批输出完全一致（链未跨批拆断、混入行被剔除）
        List<Map<String, Object>> nodes = (List<Map<String, Object>>) body.get("nodes");
        assertEquals(5, nodes.size());
        for (Map<String, Object> node : nodes) {
            assertFalse(((String) node.get("key")).startsWith("foreign.php"), "混入链的节点不得进图");
        }
        List<Map<String, Object>> edges = (List<Map<String, Object>>) body.get("edges");
        assertEquals(3, edges.size());
        List<Map<String, Object>> vulns = (List<Map<String, Object>>) body.get("vulns");
        assertEquals(2, vulns.size());
        assertEquals(Integer.valueOf(2), vulns.get(1).get("chainCount"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void limitTruncatesNodesButKeepsEdgePairIntegrity() {
        when(chainRepository.findLightByProjectId(72L)).thenReturn(Collections.singletonList(
                chain(2L, "cB", 101L, null, null)));
        when(edgeRepository.findEdgeProjectionBetween(any(Long.class), any(Long.class)))
                .thenReturn(Arrays.asList(
                        edge(2L, 0, J_HANDLE, J_EXEC, "r1", "r2"),
                        edge(2L, 1, J_EXEC, J_QUERY, "r2", "r3")));
        when(verdictRepository.findByChainEntityIdInOrderByIdAsc(anyCollection()))
                .thenReturn(Collections.singletonList(verdict(1L, 2L, "cB", "REFUTED")));
        when(vulnerabilityRepository.findAllById(any()))
                .thenReturn(Collections.singletonList(vuln(101L, "反射XSS", "CRITICAL", "b.php", 23456L)));

        Map<String, Object> body = controller.projectGraph(72L, 2).getBody();

        assertEquals(Integer.valueOf(1), body.get("truncated"));
        List<Map<String, Object>> nodes = (List<Map<String, Object>>) body.get("nodes");
        assertEquals(2, nodes.size());
        // 末节点截断后不入图：ref 不挂、指向它的边不聚合
        List<Map<String, Object>> edges = (List<Map<String, Object>>) body.get("edges");
        assertEquals(1, edges.size());
        assertEquals(K_HANDLE, edges.get(0).get("from"));
        assertEquals(K_EXEC, edges.get(0).get("to"));
        // 漏洞清单与图截断无关：chainCount 照计
        List<Map<String, Object>> vulns = (List<Map<String, Object>>) body.get("vulns");
        assertEquals(1, vulns.size());
        assertEquals(Integer.valueOf(1), vulns.get(0).get("chainCount"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void missingOrBrokenJsonFallsBackToRefIdentity() {
        when(chainRepository.findLightByProjectId(72L)).thenReturn(Collections.singletonList(
                chain(5L, "cE", null, null, null)));
        // 链 key 序列 = 首边 from + 逐边 to（中间边 from 不消费，与全模型路径同构）：
        // seq0 的 fromJson 缺失 → fromRef 直通；seq1 的 toJson 损坏 → toRef 直通
        when(edgeRepository.findEdgeProjectionBetween(any(Long.class), any(Long.class)))
                .thenReturn(Arrays.asList(
                        edge(5L, 0, null, J_EXEC, "Logical#call()V", "r2"),
                        edge(5L, 1, J_EXEC, "{broken-json", "r2", "Bad#ref")));
        when(verdictRepository.findByChainEntityIdInOrderByIdAsc(anyCollection()))
                .thenReturn(Collections.<AuditChainVerdictEntity>emptyList());

        Map<String, Object> body = controller.projectGraph(72L, 400).getBody();

        List<Map<String, Object>> nodes = (List<Map<String, Object>>) body.get("nodes");
        Set<String> keys = new LinkedHashSet<String>();
        for (Map<String, Object> node : nodes) {
            keys.add((String) node.get("key"));
        }
        // JSON 缺失/损坏 → ref 直通（file 为空的 logicalId 形态，不参与小写归一）
        assertTrue(keys.contains("Logical#call()V"));
        assertTrue(keys.contains("Bad#ref"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void emptyProjectReturnsEmptyGraphWithoutBatchQueries() {
        when(chainRepository.findLightByProjectId(72L)).thenReturn(Collections.<ChainLightRow>emptyList());

        Map<String, Object> body = controller.projectGraph(72L, 400).getBody();

        assertEquals(Integer.valueOf(0), body.get("totalChains"));
        assertEquals(Integer.valueOf(0), body.get("truncated"));
        assertTrue(((List<Map<String, Object>>) body.get("nodes")).isEmpty());
        assertTrue(((List<Map<String, Object>>) body.get("edges")).isEmpty());
        assertTrue(((List<Map<String, Object>>) body.get("vulns")).isEmpty());
        verify(edgeRepository, never()).findEdgeProjectionBetween(
                ArgumentMatchers.anyLong(), ArgumentMatchers.anyLong());
        verify(vulnerabilityRepository, never()).findAllById(any());
    }
}
