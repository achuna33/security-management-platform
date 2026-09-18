package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.service.Neo4jService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.http.ResponseEntity;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * GET /api/neo4j/call-graph/by-file：参数校验、路径归一、Go 分支查询、
 * pending 过滤随 Cypher 下发、basename 唯一 fallback 与歧义放弃。
 */
class Neo4jControllerCallGraphByFileTest {

    private Neo4jService neo4jService;
    private Neo4jController controller;

    @BeforeEach
    void setUp() {
        neo4jService = mock(Neo4jService.class);
        controller = new Neo4jController(neo4jService, null, null, null, null);
    }

    @Test
    void normalizeEntryPathStripsLeadingSlashAndDotSlashAndBackslashes() {
        assertEquals("a/b/c.go", Neo4jController.normalizeEntryPath("/a/b/c.go"));
        assertEquals("a/b/c.go", Neo4jController.normalizeEntryPath(".//a/b/c.go"));
        assertEquals("a\\b\\c.go".replace('\\', '/'), Neo4jController.normalizeEntryPath("a\\b\\c.go"));
        assertEquals("a/b/c.go", Neo4jController.normalizeEntryPath("  a/b/c.go  "));
        assertEquals("", Neo4jController.normalizeEntryPath("/"));
    }

    @Test
    void resolveCallGraphLanguageInfersByExtensionAndHonorsExplicit() {
        assertEquals("go", Neo4jController.resolveCallGraphLanguage(null, "x/y/repo.go"));
        assertEquals("go", Neo4jController.resolveCallGraphLanguage("GO", "x/y/repo.go"));
        assertEquals("java", Neo4jController.resolveCallGraphLanguage(null, "a/b/C.class"));
        assertEquals("java", Neo4jController.resolveCallGraphLanguage(null, "a/b/C.java"));
        assertEquals("php", Neo4jController.resolveCallGraphLanguage(null, "app/Http/Controllers/UserController.php"));
        assertEquals("php", Neo4jController.resolveCallGraphLanguage("PHP", "app/Http/Controllers/UserController.php"));
        assertEquals("unknown", Neo4jController.resolveCallGraphLanguage(null, "a/b/pom.xml"));
    }

    @Test
    void phpByFileRunsParameterizedLanguageQuery() {
        // PHP by-file（M2 调用图落库）：走同一参数化 cypher，$language=php
        when(neo4jService.executeQuery(contains("CALLS"), anyMap())).thenReturn(Collections.emptyList());
        when(neo4jService.executeQuery(contains("ENDS WITH"), anyMap())).thenReturn(Collections.emptyList());
        when(neo4jService.executeQuery(contains("count(m)"), anyMap())).thenReturn(Collections.emptyList());

        ResponseEntity<?> response = controller.callGraphByFile(
                34L, "app/Http/Controllers/UserController.php", null);

        assertEquals(200, response.getStatusCodeValue());
        Map<?, ?> body = (Map<?, ?>) response.getBody();
        assertEquals("ok", body.get("status"));
        Map<?, ?> meta = (Map<?, ?>) body.get("meta");
        assertEquals("php", meta.get("language"));

        ArgumentCaptor<String> cypherCaptor = ArgumentCaptor.forClass(String.class);
        @SuppressWarnings({"unchecked", "rawtypes"})
        ArgumentCaptor<Map<String, Object>> paramsCaptor =
                ArgumentCaptor.forClass((Class) Map.class);
        verify(neo4jService, org.mockito.Mockito.atLeastOnce())
                .executeQuery(cypherCaptor.capture(), paramsCaptor.capture());
        String mainCypher = cypherCaptor.getAllValues().stream()
                .filter(value -> value.contains("CALLS")).findFirst().orElse("");
        assertTrue(mainCypher.contains("m.language = $language"), mainCypher);
        int mainIndex = cypherCaptor.getAllValues().indexOf(mainCypher);
        assertEquals("php", paramsCaptor.getAllValues().get(mainIndex).get("language"));
        assertEquals(34L, paramsCaptor.getAllValues().get(mainIndex).get("projectId"));
    }

    @Test
    void goByFileReturnsExecuteQueryShapedBody() {
        List<Map<String, Object>> rows = new ArrayList<Map<String, Object>>();
        rows.add(new HashMap<String, Object>());
        when(neo4jService.executeQuery(contains("CALLS"), anyMap())).thenReturn(rows);

        ResponseEntity<?> response = controller.callGraphByFile(23L, "./go_vuln/repository.go", "go");

        assertEquals(200, response.getStatusCodeValue());
        Map<?, ?> body = (Map<?, ?>) response.getBody();
        assertEquals("ok", body.get("status"));
        assertEquals(rows, body.get("results"));
        Map<?, ?> meta = (Map<?, ?>) body.get("meta");
        assertEquals("go", meta.get("language"));
        assertEquals("go_vuln/repository.go", meta.get("file"));
        assertEquals(Boolean.FALSE, meta.get("fallback"));
    }

    @Test
    void goByFileSendsParameterizedQueryWithPendingFilters() {
        when(neo4jService.executeQuery(contains("CALLS"), anyMap())).thenReturn(Collections.emptyList());
        // exact 未命中会触发 basename 唯一性探测与 hasGoGraph 计数探测（均返回空）
        when(neo4jService.executeQuery(contains("ENDS WITH"), anyMap())).thenReturn(Collections.emptyList());
        when(neo4jService.executeQuery(contains("count(m)"), anyMap())).thenReturn(Collections.emptyList());

        controller.callGraphByFile(23L, "go_vuln/repository.go", null);

        ArgumentCaptor<String> cypherCaptor = ArgumentCaptor.forClass(String.class);
        @SuppressWarnings({"unchecked", "rawtypes"})
        ArgumentCaptor<Map<String, Object>> paramsCaptor =
                ArgumentCaptor.forClass((Class) Map.class);
        // 三次调用：主查询 + basename 探测 + hasGoGraph 计数；断言针对主查询
        verify(neo4jService, org.mockito.Mockito.times(3)).executeQuery(cypherCaptor.capture(), paramsCaptor.capture());
        String cypher = cypherCaptor.getAllValues().stream()
                .filter(value -> value.contains("CALLS"))
                .findFirst().orElse("");
        Map<String, Object> mainParams = paramsCaptor.getAllValues().get(
                cypherCaptor.getAllValues().indexOf(cypher));
        assertTrue(cypher.contains("m.file = $file"), cypher);
        // 三重 pending 过滤：m / other / r，防止查出未晋升脏节点
        assertTrue(cypher.contains("coalesce(m.pendingGraphBuildNew, false) = false"), cypher);
        assertTrue(cypher.contains("coalesce(other.pendingGraphBuildNew, false) = false"), cypher);
        assertTrue(cypher.contains("coalesce(r.pendingGraphBuildNew, false) = false"), cypher);
        // 参数绑定而非拼接：文件值只出现在参数里
        assertFalse(cypher.contains("go_vuln"), cypher);
        assertEquals(23L, mainParams.get("projectId"));
        assertEquals("go_vuln/repository.go", mainParams.get("file"));
    }

    @Test
    void goByFileFallsBackToUniqueBasenameMatchWhenExactMisses() {
        List<Map<String, Object>> rows = new ArrayList<Map<String, Object>>();
        rows.add(new HashMap<String, Object>());
        when(neo4jService.executeQuery(contains("CALLS"), anyMap()))
                .thenReturn(Collections.emptyList())
                .thenReturn(rows);
        List<Map<String, Object>> basenameRows = new ArrayList<Map<String, Object>>();
        Map<String, Object> matched = new HashMap<String, Object>();
        matched.put("file", "prefixed/go_vuln/repository.go");
        basenameRows.add(matched);
        when(neo4jService.executeQuery(contains("ENDS WITH"), anyMap())).thenReturn(basenameRows);

        ResponseEntity<?> response = controller.callGraphByFile(23L, "go_vuln/repository.go", "go");

        Map<?, ?> meta = (Map<?, ?>) ((Map<?, ?>) response.getBody()).get("meta");
        assertEquals("prefixed/go_vuln/repository.go", meta.get("file"));
        assertEquals(Boolean.TRUE, meta.get("fallback"));
        verify(neo4jService, org.mockito.Mockito.times(2)).executeQuery(contains("CALLS"), anyMap());
    }

    @Test
    void goByFileSkipsFallbackWhenBasenameAmbiguous() {
        when(neo4jService.executeQuery(contains("CALLS"), anyMap())).thenReturn(Collections.emptyList());
        List<Map<String, Object>> ambiguous = new ArrayList<Map<String, Object>>();
        Map<String, Object> first = new HashMap<String, Object>();
        first.put("file", "a/repository.go");
        Map<String, Object> second = new HashMap<String, Object>();
        second.put("file", "b/repository.go");
        ambiguous.add(first);
        ambiguous.add(second);
        when(neo4jService.executeQuery(contains("ENDS WITH"), anyMap())).thenReturn(ambiguous);

        ResponseEntity<?> response = controller.callGraphByFile(23L, "repository.go", "go");

        assertEquals(200, response.getStatusCodeValue());
        Map<?, ?> body = (Map<?, ?>) response.getBody();
        assertTrue(((List<?>) body.get("results")).isEmpty());
        assertEquals(Boolean.FALSE, ((Map<?, ?>) body.get("meta")).get("fallback"));
        verify(neo4jService, org.mockito.Mockito.times(1)).executeQuery(contains("CALLS"), anyMap());
    }

    @Test
    void javaByFileNormalizesEntryNameToClassNameAndQueriesByClass() {
        List<Map<String, Object>> rows = new ArrayList<Map<String, Object>>();
        rows.add(new HashMap<String, Object>());
        when(neo4jService.executeQuery(contains("CALLS"), anyMap())).thenReturn(rows);

        ResponseEntity<?> response = controller.callGraphByFile(23L, "BOOT-INF/classes/com/example/Svc.class", "java");

        assertEquals(200, response.getStatusCodeValue());
        Map<?, ?> body = (Map<?, ?>) response.getBody();
        assertEquals("ok", body.get("status"));
        assertEquals(rows, body.get("results"));
        Map<?, ?> meta = (Map<?, ?>) body.get("meta");
        assertEquals("java", meta.get("language"));
        assertEquals("com.example.Svc", meta.get("className"));
        assertEquals("by-class", meta.get("queryMode"));

        ArgumentCaptor<String> cypherCaptor = ArgumentCaptor.forClass(String.class);
        @SuppressWarnings({"unchecked", "rawtypes"})
        ArgumentCaptor<Map<String, Object>> paramsCaptor =
                ArgumentCaptor.forClass((Class) Map.class);
        verify(neo4jService).executeQuery(cypherCaptor.capture(), paramsCaptor.capture());
        String cypher = cypherCaptor.getValue();
        // 旧图节点无 language 属性，coalesce 兜底；className 精确匹配（与原前端行为一致）
        assertTrue(cypher.contains("coalesce(m.language, 'java') = 'java'"), cypher);
        assertTrue(cypher.contains("m.className = $className"), cypher);
        assertTrue(cypher.contains("coalesce(r.pendingGraphBuildNew, false) = false"), cypher);
        assertFalse(cypher.contains("com.example"), cypher);
        assertEquals("com.example.Svc", paramsCaptor.getValue().get("className"));
    }

    @Test
    void entryNameToJvmClassNameMatchesLegacyFrontendSemantics() {
        assertEquals("com.example.Svc", Neo4jController.entryNameToJvmClassName("BOOT-INF/classes/com/example/Svc.class"));
        assertEquals("com.example.Svc", Neo4jController.entryNameToJvmClassName("com/example/Svc.java"));
        assertEquals("a.b.C", Neo4jController.entryNameToJvmClassName("a/b/C.class"));
        // WEB-INF 场景前端原逻辑不剥离，保持零回归语义
        assertEquals("WEB-INF.classes.x.T", Neo4jController.entryNameToJvmClassName("WEB-INF/classes/x/T.class"));
    }

    @Test
    void javaLanguageRoutesToByClassBranch() {
        when(neo4jService.executeQuery(contains("CALLS"), anyMap())).thenReturn(Collections.emptyList());

        ResponseEntity<?> response = controller.callGraphByFile(23L, "com/example/Svc.java", "java");

        assertEquals(200, response.getStatusCodeValue());
        Map<?, ?> meta = (Map<?, ?>) ((Map<?, ?>) response.getBody()).get("meta");
        assertEquals("by-class", meta.get("queryMode"));
    }

    @Test
    void unknownLanguageIsRejected() {
        ResponseEntity<?> response = controller.callGraphByFile(23L, "a/b/pom.xml", null);

        assertEquals(400, response.getStatusCodeValue());
        verify(neo4jService, never()).executeQuery(anyString(), anyMap());
    }

    @Test
    void emptyGoResultsExposeHasGoGraphFalseWhenProjectGraphMissing() {
        when(neo4jService.executeQuery(contains("CALLS"), anyMap())).thenReturn(Collections.emptyList());
        when(neo4jService.executeQuery(contains("ENDS WITH"), anyMap())).thenReturn(Collections.emptyList());
        List<Map<String, Object>> countRows = new ArrayList<Map<String, Object>>();
        Map<String, Object> count = new HashMap<String, Object>();
        count.put("count", 0L);
        countRows.add(count);
        when(neo4jService.executeQuery(contains("count(m)"), anyMap())).thenReturn(countRows);

        ResponseEntity<?> response = controller.callGraphByFile(23L, "go_vuln/repository.go", "go");

        Map<?, ?> meta = (Map<?, ?>) ((Map<?, ?>) response.getBody()).get("meta");
        assertEquals(Boolean.FALSE, meta.get("hasGoGraph"));
    }

    @Test
    void emptyGoResultsExposeHasGoGraphTrueWhenGraphExists() {
        when(neo4jService.executeQuery(contains("CALLS"), anyMap())).thenReturn(Collections.emptyList());
        when(neo4jService.executeQuery(contains("ENDS WITH"), anyMap())).thenReturn(Collections.emptyList());
        List<Map<String, Object>> countRows = new ArrayList<Map<String, Object>>();
        Map<String, Object> count = new HashMap<String, Object>();
        count.put("count", 833L);
        countRows.add(count);
        when(neo4jService.executeQuery(contains("count(m)"), anyMap())).thenReturn(countRows);

        ResponseEntity<?> response = controller.callGraphByFile(23L, "go_vuln/repository.go", "go");

        Map<?, ?> meta = (Map<?, ?>) ((Map<?, ?>) response.getBody()).get("meta");
        assertEquals(Boolean.TRUE, meta.get("hasGoGraph"));
    }

    @Test
    void nonEmptyGoResultsSkipHasGoGraphProbe() {
        List<Map<String, Object>> rows = new ArrayList<Map<String, Object>>();
        rows.add(new HashMap<String, Object>());
        when(neo4jService.executeQuery(contains("CALLS"), anyMap())).thenReturn(rows);

        ResponseEntity<?> response = controller.callGraphByFile(23L, "go_vuln/repository.go", "go");

        Map<?, ?> meta = (Map<?, ?>) ((Map<?, ?>) response.getBody()).get("meta");
        assertEquals(Boolean.TRUE, meta.get("hasGoGraph"));
        verify(neo4jService, never()).executeQuery(contains("count(m)"), anyMap());
        verify(neo4jService, never()).executeQuery(contains("ENDS WITH"), anyMap());
    }

    @Test
    void blankEntryNameIsRejected() {
        ResponseEntity<?> response = controller.callGraphByFile(23L, " / ", null);

        assertEquals(400, response.getStatusCodeValue());
        verify(neo4jService, never()).executeQuery(anyString(), anyMap());
    }
}
