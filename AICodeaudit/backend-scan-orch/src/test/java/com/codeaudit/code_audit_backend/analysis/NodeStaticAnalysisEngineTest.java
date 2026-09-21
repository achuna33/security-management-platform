package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.analysis.node.NodeCallGraphPersistenceService;
import com.codeaudit.code_audit_backend.analysis.node.NodeGraphCandidateService;
import com.codeaudit.code_audit_backend.analysis.node.NodeLockfileHandoffService;
import com.codeaudit.code_audit_backend.analysis.node.NodeFindingPersistenceService;
import com.codeaudit.code_audit_backend.analysis.worker.NodeAnalysisWorkerClient;
import com.codeaudit.code_audit_backend.analysis.worker.NodeWorkerProperties;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class NodeStaticAnalysisEngineTest {

    @Test
    void capabilitiesDoNotStaticallyClaimFrameworkModels() {
        NodeAnalysisWorkerClient client = mock(NodeAnalysisWorkerClient.class);
        when(client.localAvailable()).thenReturn(false);
        when(client.remoteAvailable()).thenReturn(false);
        NodeStaticAnalysisEngine engine = new NodeStaticAnalysisEngine(
                client,
                new NodeWorkerProperties(),
                mock(NodeFindingPersistenceService.class),
                mock(NodeCallGraphPersistenceService.class),
                mock(NodeGraphCandidateService.class),
                mock(NodeLockfileHandoffService.class),
                mock(AnalysisRunService.class));
        assertFalse(engine.capabilities().isFrameworkModels(),
                "Node 不得在无版本化框架模型包健康检查时静态宣称 frameworkModels=true");
        assertEquals("AST_HEURISTIC", engine.capabilities().getAnalysisLevel());
    }
}
