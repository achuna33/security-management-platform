package com.codeaudit.code_audit_backend.audit.inspect;

import com.codeaudit.code_audit_backend.analysis.worker.GoDeepWorkerClient;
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
    void phpExposesCallGraphByFileOnly() {
        // PHP（M2）：调用图按文件落 Neo4j → callGraph tab；AST/ANTLR/CPG/跳转定义不开放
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
}
