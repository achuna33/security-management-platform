package com.codeaudit.code_audit_backend.scan.incremental;

import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.scan.CallGraphSemanticProfileProvider;
import com.codeaudit.code_audit_backend.service.SastRuleService;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.mockito.Mockito.mock;

class ScanScopeVersionServiceTest {

    @Test
    void csharpUsesIndependentContractNotPhpExternalFallback() throws Exception {
        ScanScopeVersionService service = new ScanScopeVersionService(
                mock(SastRuleService.class), mock(CallGraphSemanticProfileProvider.class));
        setField(service, "csharpSastModelVersion", "csharp-sast-contract-3");
        setField(service, "externalEngineModelVersion", "external-engine-contract-1");
        ScanOptions options = new ScanOptions();
        service.capture(AnalysisEngineCodes.CSHARP_SAST, "csharp", options);
        assertEquals("csharp-sast-contract-3", options.getAnalysisModelVersion());
        assertFalse(options.getAnalysisModelVersion().startsWith("external-engine-contract-1"));
    }

    private static void setField(Object target, String name, Object value) throws Exception {
        Field field = target.getClass().getDeclaredField(name);
        field.setAccessible(true);
        field.set(target, value);
    }
}
