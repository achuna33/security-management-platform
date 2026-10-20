package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.repository.AuditChainRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.when;

/**
 * TODO-153/PR-E：链融合诊断服务——空态零值不抛、计数正确、载荷结构完整。
 */
@ExtendWith(MockitoExtension.class)
class ChainFusionDiagnosticsServiceTest {

    @Mock
    private AuditChainRepository auditChainRepository;

    private ChainFusionDiagnosticsService service;

    @BeforeEach
    void setUp() {
        service = new ChainFusionDiagnosticsService();
    }

    @Test
    void 空态_全部依赖缺席_零值不抛() {
        Map<String, Object> body = service.diagnostics(42L);
        assertEquals("UNKNOWN", body.get("mode"));
        assertEquals(Boolean.FALSE, body.get("injectionEnabled"));
        assertEquals(Boolean.FALSE, body.get("adjacencyAvailable"));
        assertEquals(0L, ((Map<String, Object>) body.get("chains")).get("total"));
        assertEquals(0L, ((Map<String, Object>) body.get("verdicts")).get("total"));
        assertNotNull(body.get("persistence"));
        assertNotNull(body.get("fusion"));
        assertTrue(((java.util.List<?>) body.get("recentEvents")).isEmpty());
    }

    @Test
    void 有链项目_计数正确() {
        ReflectionTestUtils.setField(service, "auditChainRepository", auditChainRepository);
        when(auditChainRepository.countByProjectId(42L)).thenReturn(120L);
        when(auditChainRepository.countByProjectIdAndCoverageJsonIsNotNull(42L)).thenReturn(4L);
        when(auditChainRepository.countByProjectIdAndSource(42L, "SAST")).thenReturn(118L);
        when(auditChainRepository.countByProjectIdAndSource(42L, "LLM")).thenReturn(2L);
        when(auditChainRepository.countByProjectIdAndSource(42L, "HYBRID")).thenReturn(0L);

        Map<String, Object> body = service.diagnostics(42L);
        Map<String, Object> chains = (Map<String, Object>) body.get("chains");
        assertEquals(120L, chains.get("total"));
        assertEquals(4L, chains.get("bounded"));
        Map<String, Object> bySource = (Map<String, Object>) chains.get("bySource");
        assertEquals(118L, bySource.get("SAST"));
        assertEquals(2L, bySource.get("LLM"));

        Map<String, Object> verdicts = (Map<String, Object>) body.get("verdicts");
        assertEquals(120L, verdicts.get("total"));
        assertEquals(120L, verdicts.get("undisposed"), "无 jdbc 时 disposed=0 → 全部未处置");
        assertFalse(((Map<String, Object>) body.get("fusion")).isEmpty());
    }
}
