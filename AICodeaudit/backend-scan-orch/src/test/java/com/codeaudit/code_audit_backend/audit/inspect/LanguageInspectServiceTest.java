package com.codeaudit.code_audit_backend.audit.inspect;

import com.codeaudit.code_audit_backend.analysis.worker.GoDeepWorkerClient;
import com.codeaudit.code_audit_backend.analysis.worker.JavaDeepWorkerClient;
import com.codeaudit.code_audit_backend.analysis.worker.PhpAnalysisWorkerClient;
import com.codeaudit.code_audit_backend.analysis.worker.WorkerCapabilitiesResponse;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Collections;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class LanguageInspectServiceTest {

    @Mock
    private ProjectConfigService projectConfigService;

    @Mock
    private GoDeepWorkerClient goDeepWorkerClient;

    @Mock
    private PhpAnalysisWorkerClient phpAnalysisWorkerClient;

    @Mock
    private JavaDeepWorkerClient javaDeepWorkerClient;

    @InjectMocks
    private LanguageInspectService languageInspectService;

    @Test
    void goWithWorkerAstDumpExposesAstAndCallGraphTabs() {
        ProjectConfigDTO config = new ProjectConfigDTO();
        config.setLanguage("go");
        config.setEngine("GO_DEEP");
        when(projectConfigService.getProjectConfigByProjectId(1L)).thenReturn(config);

        WorkerCapabilitiesResponse.Capability ast = new WorkerCapabilitiesResponse.Capability();
        ast.setId(LanguageInspectService.CAP_AST_DUMP);
        WorkerCapabilitiesResponse worker = new WorkerCapabilitiesResponse();
        worker.setEngine("GO_DEEP");
        worker.setLanguage("go");
        worker.setCapabilities(Collections.singletonList(ast));
        when(goDeepWorkerClient.capabilities()).thenReturn(worker);

        Map<String, Object> body = languageInspectService.resolve(1L, null);
        assertEquals(true, body.get("workerReachable"));
        @SuppressWarnings("unchecked")
        Map<String, Object> tabs = (Map<String, Object>) body.get("supportedTabs");
        assertEquals(true, tabs.get("ast"));
        assertEquals(false, tabs.get("antlr"));
        assertEquals(false, tabs.get("cpg"));
        assertEquals(true, tabs.get("callGraph"));
        @SuppressWarnings("unchecked")
        List<String> caps = (List<String>) body.get("capabilities");
        assertTrue(caps.contains(LanguageInspectService.CAP_AST_DUMP));
        assertTrue(caps.contains(LanguageInspectService.CAP_CALLGRAPH_FILE_READ));
    }

    @Test
    void goWhenWorkerUnreachableDisablesAstButKeepsCallGraphRead() {
        ProjectConfigDTO config = new ProjectConfigDTO();
        config.setLanguage("go");
        config.setEngine("GO_DEEP");
        when(projectConfigService.getProjectConfigByProjectId(2L)).thenReturn(config);
        when(goDeepWorkerClient.capabilities()).thenReturn(null);

        Map<String, Object> body = languageInspectService.resolve(2L, "go");
        assertEquals(false, body.get("workerReachable"));
        @SuppressWarnings("unchecked")
        Map<String, Object> tabs = (Map<String, Object>) body.get("supportedTabs");
        assertEquals(false, tabs.get("ast"));
        assertEquals(true, tabs.get("callGraph"));
    }

    @Test
    void javaFamilyKeepsJvmAstAntlrCpgWithoutWorkerAstDump() {
        Map<String, Object> body = languageInspectService.resolve(null, "java");
        assertFalse((Boolean) body.get("workerReachable"));
        @SuppressWarnings("unchecked")
        Map<String, Object> tabs = (Map<String, Object>) body.get("supportedTabs");
        assertEquals(true, tabs.get("ast"));
        assertEquals(true, tabs.get("antlr"));
        assertEquals(true, tabs.get("cpg"));
        assertEquals(true, tabs.get("callGraph"));
    }

    @Test
    void javaInspectAvailableExposesInspectCaps() {
        when(javaDeepWorkerClient.inspectAvailable()).thenReturn(true);
        Map<String, Object> body = languageInspectService.resolve(null, "java");
        assertEquals(true, body.get("workerReachable"));
        @SuppressWarnings("unchecked")
        List<String> caps = (List<String>) body.get("capabilities");
        assertTrue(caps.contains(LanguageInspectService.CAP_INSPECT_AST));
        assertTrue(caps.contains(LanguageInspectService.CAP_INSPECT_CPG));
        @SuppressWarnings("unchecked")
        Map<String, Object> tabs = (Map<String, Object>) body.get("supportedTabs");
        assertEquals(true, tabs.get("cpg"));
    }

    @Test
    void phpExposesCallGraphByFileOnly() {
        // PHP worker 不可达：仅 Neo4j by-file 调用图；AST/语法树/CPG 需引擎 inspect.*
        Map<String, Object> body = languageInspectService.resolve(null, "php");
        assertFalse((Boolean) body.get("workerReachable"));
        @SuppressWarnings("unchecked")
        Map<String, Object> tabs = (Map<String, Object>) body.get("supportedTabs");
        assertEquals(true, tabs.get("code"));
        assertEquals(false, tabs.get("ast"));
        assertEquals(false, tabs.get("antlr"));
        assertEquals(false, tabs.get("cpg"));
        assertEquals(true, tabs.get("callGraph"));
        assertEquals(false, tabs.get("goToDefinition"));
        @SuppressWarnings("unchecked")
        List<String> caps = (List<String>) body.get("capabilities");
        assertTrue(caps.contains(LanguageInspectService.CAP_CALLGRAPH_FILE_READ));
        assertEquals("php", body.get("language"));
    }

    @Test
    void phpWithWorkerInspectCapsExposesAllFourTabs() {
        // PHP 引擎 inspect.*（worker-v2）：结构树/语法树/属性图 + 调用链路全开
        WorkerCapabilitiesResponse worker = new WorkerCapabilitiesResponse();
        worker.setEngine("PHP_SAST");
        worker.setLanguage("php");
        WorkerCapabilitiesResponse.Capability ast = new WorkerCapabilitiesResponse.Capability();
        ast.setId(LanguageInspectService.CAP_INSPECT_AST);
        WorkerCapabilitiesResponse.Capability syntaxTree = new WorkerCapabilitiesResponse.Capability();
        syntaxTree.setId(LanguageInspectService.CAP_INSPECT_SYNTAX_TREE);
        WorkerCapabilitiesResponse.Capability callGraph = new WorkerCapabilitiesResponse.Capability();
        callGraph.setId(LanguageInspectService.CAP_INSPECT_CALL_GRAPH);
        WorkerCapabilitiesResponse.Capability cpg = new WorkerCapabilitiesResponse.Capability();
        cpg.setId(LanguageInspectService.CAP_INSPECT_CPG);
        worker.setCapabilities(java.util.Arrays.asList(ast, syntaxTree, callGraph, cpg));
        when(phpAnalysisWorkerClient.capabilities()).thenReturn(worker);

        Map<String, Object> body = languageInspectService.resolve(null, "php");
        assertEquals(true, body.get("workerReachable"));
        assertEquals("PHP_SAST", body.get("engine"));
        @SuppressWarnings("unchecked")
        Map<String, Object> tabs = (Map<String, Object>) body.get("supportedTabs");
        assertEquals(true, tabs.get("ast"));
        assertEquals(true, tabs.get("antlr"));
        assertEquals(true, tabs.get("cpg"));
        assertEquals(true, tabs.get("callGraph"));
        assertEquals(false, tabs.get("goToDefinition"));
        @SuppressWarnings("unchecked")
        List<String> caps = (List<String>) body.get("capabilities");
        assertTrue(caps.contains(LanguageInspectService.CAP_INSPECT_AST));
        assertTrue(caps.contains(LanguageInspectService.CAP_INSPECT_CPG));
    }

    @Test
    void csharpExposesCallGraphByFileOnly() {
        Map<String, Object> body = languageInspectService.resolve(null, "csharp");
        assertFalse((Boolean) body.get("workerReachable"));
        @SuppressWarnings("unchecked")
        Map<String, Object> tabs = (Map<String, Object>) body.get("supportedTabs");
        assertEquals(true, tabs.get("code"));
        assertEquals(false, tabs.get("ast"));
        assertEquals(false, tabs.get("antlr"));
        assertEquals(false, tabs.get("cpg"));
        assertEquals(true, tabs.get("callGraph"));
        assertEquals(false, tabs.get("goToDefinition"));
        @SuppressWarnings("unchecked")
        List<String> caps = (List<String>) body.get("capabilities");
        assertTrue(caps.contains(LanguageInspectService.CAP_CALLGRAPH_FILE_READ));
        assertEquals("csharp", body.get("language"));
    }

    @Test
    void javascriptExposesCallGraphByFileOnly() {
        Map<String, Object> body = languageInspectService.resolve(null, "javascript");
        assertFalse((Boolean) body.get("workerReachable"));
        @SuppressWarnings("unchecked")
        Map<String, Object> tabs = (Map<String, Object>) body.get("supportedTabs");
        assertEquals(true, tabs.get("code"));
        assertEquals(false, tabs.get("ast"));
        assertEquals(false, tabs.get("antlr"));
        assertEquals(false, tabs.get("cpg"));
        assertEquals(true, tabs.get("callGraph"));
        assertEquals(false, tabs.get("goToDefinition"));
        @SuppressWarnings("unchecked")
        List<String> caps = (List<String>) body.get("capabilities");
        assertTrue(caps.contains(LanguageInspectService.CAP_CALLGRAPH_FILE_READ));
        assertEquals("javascript", body.get("language"));
    }
}
