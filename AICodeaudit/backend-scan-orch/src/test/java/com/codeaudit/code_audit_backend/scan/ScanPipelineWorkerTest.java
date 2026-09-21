package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.analysis.AnalysisWarning;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ScanPipelineWorkerTest {

    @Test
    void lightweightDetectorWarningIsNotBlocking() {
        AnalysisWarning info = AnalysisWarning.builder()
                .code(ArtifactDetectorCoverageMerge.LIGHTWEIGHT)
                .severity("INFO")
                .message("附加检测器为轻量文本检测，不是调用图污点主引擎")
                .build();
        assertFalse(ScanPipelineWorker.hasBlockingPipelineWarning(Collections.singletonList(info)));
        AnalysisWarning taint = AnalysisWarning.builder()
                .code(ArtifactDetectorCoverageMerge.NOT_MAIN_ENGINE_TAINT)
                .severity("WARNING")
                .message("零命中不能当作该语言 SAST/污点分析已完成")
                .build();
        assertTrue(ScanPipelineWorker.hasBlockingPipelineWarning(Collections.singletonList(taint)));
    }

    @Test
    void phpSastEngineSkipsJavaCallGraph() {
        ScanExecutionContext php = ScanExecutionContext.builder()
                .taskId(1L)
                .projectId(45L)
                .engine("PHP_SAST")
                .language("php")
                .skipCallGraph(false)
                .build();
        assertFalse(php.isBuiltinEngine());
        assertTrue(php.isPhpSastEngine());
    }

    @Test
    void reusableCallGraphBaselineDependsOnCallGraphCompletenessOnly() {
        CallGraphParseStats complete = new CallGraphParseStats(
                "java源码", "AST", 12, 12, 0, 0, 120, 48,
                Collections.<String>emptyList(), Collections.<String>emptyList());
        CallGraphParseStats incomplete = new CallGraphParseStats(
                "java源码", "AST", 12, 11, 0, 1, 120, 48,
                Collections.singletonList("Broken.java"), Collections.<String>emptyList());

        assertTrue(ScanPipelineWorker.isReusableCallGraphBaseline(complete));
        assertFalse(ScanPipelineWorker.isReusableCallGraphBaseline(incomplete));
        assertFalse(ScanPipelineWorker.isReusableCallGraphBaseline(null));
    }

    @Test
    void fullScanOnlyForcesCallGraphRebuildWhenOverwriteIsRequested() {
        assertFalse(ScanPipelineWorker.shouldForceCallGraphRebuild(false));
        assertTrue(ScanPipelineWorker.shouldForceCallGraphRebuild(true));
    }

    @Test
    void mapperCallerChainsAreAppendedWithPrimaryVulnKeyAnchor() {
        Map<String, Object> row = artifactRow();
        Map<String, Object> primary = ScanPipelineWorker.primaryCallGraphRow(row);
        List<Map<String, Object>> engineRows = new ArrayList<Map<String, Object>>();
        engineRows.add(primary);

        int appended = ScanPipelineWorker.appendMapperCallerChainRows(row, primary, engineRows);

        // chains 共 3 条：第 1 条与主链重复被跳过，其余 2 条追加
        assertEquals(2, appended);
        assertEquals(3, engineRows.size());

        Map<String, Object> extra = engineRows.get(1);
        assertEquals("d->b->c", extra.get("relationship"));
        // vulnKey 锚点被统一为主链链首（a 节点）的 className/name/line
        Map<String, Object> extraHead = nodeProps(extra, "d");
        assertEquals("com.example.UserController", extraHead.get("className"));
        assertEquals("getUserBySearch", extraHead.get("name"));
        assertEquals("31", extraHead.get("line"));
        // logicalId 保留备选链真实入口，链轨迹与前端入口匹配不受影响
        assertEquals("com.example.UserServiceImpl.getList()", extraHead.get("logicalId"));
        // 链级上下文从父行继承
        assertEquals("select", extra.get("sinkPattern"));
        // 主链未被污染
        assertEquals("com.example.UserController", nodeProps(primary, "a").get("className"));
        // 原始 callGraph 树未被污染（覆盖发生在拷贝上）
        List<Object> chains = mapperChains(row);
        @SuppressWarnings("unchecked")
        Map<String, Object> chain1 = (Map<String, Object>) chains.get(1);
        assertEquals("com.example.UserServiceImpl", nodeProps(chain1, "d").get("className"));
    }

    @Test
    void mapperCallerChainsRespectEvidenceMaxChainsBudget() {
        Map<String, Object> row = artifactRow();
        List<Object> chains = mapperChains(row);
        for (int i = 0; i < 15; i++) {
            String var = "e" + i;
            Map<String, Object> chain = new HashMap<String, Object>();
            chain.put("relationship", var + "->b->c");
            chain.put(var, node("com.example.Other" + i, "entry" + i, String.valueOf(i),
                    "com.example.Other" + i + ".entry" + i + "()"));
            chain.put("b", node("com.example.UserService", "getList", "12",
                    "com.example.UserService.getList()"));
            chain.put("c", node("mappers/UserMapper.xml", "select", "70",
                    "mappers/UserMapper.xml.select()"));
            chains.add(chain);
        }
        Map<String, Object> primary = ScanPipelineWorker.primaryCallGraphRow(row);
        List<Map<String, Object>> engineRows = new ArrayList<Map<String, Object>>();
        engineRows.add(primary);

        int appended = ScanPipelineWorker.appendMapperCallerChainRows(row, primary, engineRows);

        // 上限 10 条：主链占 1 条，备选链最多追加 9 条
        assertEquals(9, appended);
        assertEquals(10, engineRows.size());
    }

    @Test
    void mapperCallerChainsSkipMalformedAndDuplicateEntries() {
        Map<String, Object> row = artifactRow();
        List<Object> chains = mapperChains(row);
        // 非 Map、缺 relationship、空 relationship、与既有链重复 —— 全部跳过
        chains.add("not-a-map");
        chains.add(new HashMap<String, Object>());
        Map<String, Object> emptyRel = new HashMap<String, Object>();
        emptyRel.put("relationship", " ");
        chains.add(emptyRel);
        Map<String, Object> dup = new HashMap<String, Object>();
        dup.put("relationship", "d->b->c");
        dup.put("d", node("com.example.UserServiceImpl", "getList", "8",
                "com.example.UserServiceImpl.getList()"));
        chains.add(dup);

        Map<String, Object> primary = ScanPipelineWorker.primaryCallGraphRow(row);
        List<Map<String, Object>> engineRows = new ArrayList<Map<String, Object>>();
        engineRows.add(primary);

        int appended = ScanPipelineWorker.appendMapperCallerChainRows(row, primary, engineRows);

        assertEquals(2, appended);
        assertEquals(3, engineRows.size());
        // 无 mapperCallerGraph / 入参为空时不追加
        assertEquals(0, ScanPipelineWorker.appendMapperCallerChainRows(
                new HashMap<String, Object>(), primary, engineRows));
        assertEquals(0, ScanPipelineWorker.appendMapperCallerChainRows(null, primary, engineRows));
    }

    // ---- 测试数据构造 ----

    /** 主链 a->b->c（controller -> service -> mapper xml），备选链 d->b->c 与 f->b->c。 */
    private static Map<String, Object> artifactRow() {
        Map<String, Object> row = new HashMap<String, Object>();
        row.put("relationship", "a->b->c");
        row.put("a", node("com.example.UserController", "getUserBySearch", "31",
                "com.example.UserController.getUserBySearch()"));
        row.put("b", node("com.example.UserService", "getList", "12",
                "com.example.UserService.getList()"));
        row.put("c", node("mappers/UserMapper.xml", "select", "70",
                "mappers/UserMapper.xml.select()"));
        row.put("sinkPattern", "select");

        Map<String, Object> chain1 = new HashMap<String, Object>();
        chain1.put("relationship", "d->b->c");
        chain1.put("d", node("com.example.UserServiceImpl", "getList", "8",
                "com.example.UserServiceImpl.getList()"));
        chain1.put("b", node("com.example.UserService", "getList", "12",
                "com.example.UserService.getList()"));
        chain1.put("c", node("mappers/UserMapper.xml", "select", "70",
                "mappers/UserMapper.xml.select()"));

        Map<String, Object> chain2 = new HashMap<String, Object>();
        chain2.put("relationship", "f->b->c");
        chain2.put("f", node("com.example.UserController", "goUserManagePage", "55",
                "com.example.UserController.goUserManagePage()"));
        chain2.put("b", node("com.example.UserService", "getList", "12",
                "com.example.UserService.getList()"));
        chain2.put("c", node("mappers/UserMapper.xml", "select", "70",
                "mappers/UserMapper.xml.select()"));

        // chains[0] 与主链 relationship 相同，应被去重跳过
        Map<String, Object> chain0 = new HashMap<String, Object>();
        chain0.put("relationship", "a->b->c");

        Map<String, Object> mapperGraph = new HashMap<String, Object>();
        List<Object> chains = new ArrayList<Object>();
        chains.add(chain0);
        chains.add(chain1);
        chains.add(chain2);
        mapperGraph.put("chains", chains);
        row.put("mapperCallerGraph", mapperGraph);
        return row;
    }

    private static Map<String, Object> node(String className, String name, String line, String logicalId) {
        Map<String, Object> props = new HashMap<String, Object>();
        props.put("className", className);
        props.put("name", name);
        props.put("line", line);
        props.put("logicalId", logicalId);
        Map<String, Object> node = new HashMap<String, Object>();
        node.put("name", name);
        node.put("properties", props);
        return node;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> nodeProps(Map<String, Object> row, String var) {
        return (Map<String, Object>) ((Map<String, Object>) row.get(var)).get("properties");
    }

    @SuppressWarnings("unchecked")
    private static List<Object> mapperChains(Map<String, Object> row) {
        return (List<Object>) ((Map<String, Object>) row.get("mapperCallerGraph")).get("chains");
    }
}
