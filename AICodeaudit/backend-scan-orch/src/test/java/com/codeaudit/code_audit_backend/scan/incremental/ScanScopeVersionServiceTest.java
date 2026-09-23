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

    @Test
    void phpUsesDedicatedContractNotExternalFallback() throws Exception {
        ScanScopeVersionService service = new ScanScopeVersionService(
                mock(SastRuleService.class), mock(CallGraphSemanticProfileProvider.class));
        setField(service, "phpSastModelVersion", "php-sast-contract-2");
        setField(service, "externalEngineModelVersion", "external-engine-contract-1");
        ScanOptions options = new ScanOptions();
        service.capture(AnalysisEngineCodes.PHP_SAST, "php", options);
        assertEquals("php-sast-contract-2", options.getAnalysisModelVersion());
        assertFalse(options.getAnalysisModelVersion().startsWith("external-engine-contract-1"));
    }

    @Test
    void goAndJavaDeepDefaultsAreContract2() throws Exception {
        ScanScopeVersionService service = new ScanScopeVersionService(
                mock(SastRuleService.class), mock(CallGraphSemanticProfileProvider.class));
        setField(service, "javaDeepModelVersion", "java-deep-contract-2");
        setField(service, "goDeepModelVersion", "go-deep-contract-2");
        ScanOptions java = new ScanOptions();
        service.capture(AnalysisEngineCodes.JAVA_DEEP, "java", java);
        assertEquals("java-deep-contract-2", java.getAnalysisModelVersion());
        ScanOptions go = new ScanOptions();
        service.capture(AnalysisEngineCodes.GO_DEEP, "go", go);
        assertEquals("go-deep-contract-2", go.getAnalysisModelVersion());
    }

    private static void setField(Object target, String name, Object value) throws Exception {
        Field field = target.getClass().getDeclaredField(name);
        field.setAccessible(true);
        field.set(target, value);
    }
}
