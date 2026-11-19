package com.codeaudit.code_audit_backend.audit.ai.evidence;

import org.junit.jupiter.api.Test;
import java.nio.charset.StandardCharsets;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

class AuditPythonApplicationAssemblyTest {
    @Test
    void crossFileMountsHaveFrozenSourceBindingsButNotEffectiveExposureQualification() {
        Map<String, byte[]> files = files(); Map<String, Object> result = check(files);
        assertEquals("PARTIAL", result.get("status")); assertEquals(2, ((List<?>) result.get("moduleSources")).size());
        assertEquals(AuditPythonApplicationAssembly.BOUNDARY, result.get("boundary"));
        assertNotNull(result.get("scriptSha256")); assertNotNull(result.get("catalogueDigest")); assertNotNull(result.get("parserVersion"));
        assertEquals(2, ((Map<?, ?>) result.get("frozenSourceDigests")).size());
        Map<?, ?> exposure = (Map<?, ?>) ((List<?>) result.get("routeExposures")).get(0);
        assertEquals("/api/orders", exposure.get("path")); assertEquals("DECLARATION_MOUNT_CANDIDATE_NOT_EFFECTIVE_EXPOSURE", exposure.get("resolution"));
    }

    @Test
    void cachedResultsCannotLoseMountCandidatesOrFullSources() {
        Map<String, byte[]> files = files(); AuditPythonApplicationAssembly checker = new AuditPythonApplicationAssembly();
        PythonAuthorizationFacts.Operation operation = operation(files);
        Map<String, Object> result = checker.check(operation, new ArrayList<String>(files.keySet()), files::get);
        ((List<?>) result.get("moduleSources")).clear(); ((List<?>) result.get("routeExposures")).clear();
        Map<String, Object> restored = checker.check(operation, new ArrayList<String>(files.keySet()), ignored -> { fail("Frozen result must be cached"); return null; });
        assertEquals(2, ((List<?>) restored.get("moduleSources")).size()); assertEquals(1, ((List<?>) restored.get("routeExposures")).size());
    }

    @Test
    void unsafeDuplicateAndOversizeCataloguesAreRejectedBeforeReading() {
        Map<String, byte[]> files = files();
        for (String path : Arrays.asList("../escape.py", "/absolute.py", "./orders.py", "nested//orders.py", "C:/x.py", "back\\slash.py", "nul\u0000.py")) {
            assertEquals("ASSEMBLY_PATH_INVALID", new AuditPythonApplicationAssembly().check(operation(files), Arrays.asList("orders.py", path), ignored -> { fail("Unsafe paths must not be read"); return null; }).get("reasonCode"));
        }
        assertEquals("ASSEMBLY_CATALOGUE_INVALID_OR_LIMIT", new AuditPythonApplicationAssembly().check(operation(files), Collections.nCopies(33, "orders.py"), files::get).get("reasonCode"));
        assertEquals("ASSEMBLY_CATALOGUE_INVALID_OR_LIMIT", new AuditPythonApplicationAssembly().check(operation(files), Arrays.asList("orders.py", "orders.py"), files::get).get("reasonCode"));
    }

    @Test
    void missingOversizedAndMalformedSourceCannotAcquireMountQualification() {
        Map<String, byte[]> files = files(); files.put("bootstrap.py", new byte[65537]);
        assertEquals("ASSEMBLY_SOURCE_BYTES_LIMIT", check(files).get("reasonCode"));
        files = files(); files.put("bootstrap.py", null);
        assertEquals("ASSEMBLY_FROZEN_SOURCE_UNAVAILABLE", check(files).get("reasonCode"));
        files = files(); files.put("bootstrap.py", new byte[] {(byte) 0xc3, (byte) 0x28});
        Map<String, Object> result = check(files); assertEquals("ASSEMBLY_SOURCE_ENCODING_UNSUPPORTED", result.get("reasonCode"));
        assertFalse(result.containsKey("moduleSources"));
    }

    @Test
    void wrongHandlerSourceAndAnchorCannotBorrowAnotherHandlerExposure() {
        Map<String, byte[]> files = files(); PythonAuthorizationFacts.Operation operation = operation(files);
        operation.getHandlerSource().setSourceSha256(String.join("", Collections.nCopies(64, "0")));
        assertEquals("ASSEMBLY_HANDLER_SOURCE_DIGEST_MISMATCH", new AuditPythonApplicationAssembly().check(operation, new ArrayList<String>(files.keySet()), files::get).get("reasonCode"));
        operation = operation(files); operation.getHandlerSource().setByteStart(0);
        Map<String, Object> result = new AuditPythonApplicationAssembly().check(operation, new ArrayList<String>(files.keySet()), files::get);
        assertEquals("UNRESOLVED", result.get("status")); assertEquals("ASSEMBLY_HANDLER_ANCHOR_MISMATCH", result.get("reasonCode"));
    }

    @Test
    void anyScannedParseFailureDoesNotSilentlyRemovePotentialBootstrap() {
        Map<String, byte[]> files = files(); files.put("broken.py", "not valid python !".getBytes(StandardCharsets.UTF_8));
        Map<String, Object> result = check(files);
        assertEquals("UNRESOLVED", result.get("status")); assertEquals("ASSEMBLY_AST_PARSE_OR_PACKET_UNSUPPORTED", result.get("reasonCode"));
        assertFalse(result.containsKey("routeExposures"));
    }

    @Test
    void differentHandlerAnchorsCannotResetTheProcessBudget() {
        Map<String, byte[]> files = files(); AuditPythonApplicationAssembly checker = new AuditPythonApplicationAssembly();
        PythonAuthorizationFacts.Operation operation = operation(files);
        for (int index = 0; index < 32; index++) {
            operation.getHandlerSource().setByteStart(index);
            assertEquals("UNRESOLVED", checker.check(operation, new ArrayList<String>(files.keySet()), files::get).get("status"));
        }
        operation.getHandlerSource().setByteStart(32);
        assertEquals("ASSEMBLY_AST_WORK_BUDGET", checker.check(operation, new ArrayList<String>(files.keySet()), files::get).get("reasonCode"));
    }

    @Test
    void absentArchiveOrHandlerCannotBeInterpretedAsNoExposures() {
        assertEquals("ASSEMBLY_HANDLER_OUTSIDE_CATALOGUE", new AuditPythonApplicationAssembly().check(null, new ArrayList<String>(files().keySet()), files()::get).get("reasonCode"));
        assertEquals("ASSEMBLY_FROZEN_ARCHIVE_UNAVAILABLE", new AuditPythonApplicationAssembly().check(operation(files()), (com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession) null, files()::get).get("reasonCode"));
    }

    private static Map<String, Object> check(Map<String, byte[]> files) { return new AuditPythonApplicationAssembly().check(operation(files), new ArrayList<String>(files.keySet()), files::get); }

    private static Map<String, byte[]> files() {
        Map<String, byte[]> files = new LinkedHashMap<String, byte[]>();
        files.put("orders.py", "from fastapi import APIRouter\nrouter = APIRouter()\n@router.get('/orders')\ndef handler():\n    return 1\n".getBytes(StandardCharsets.UTF_8));
        files.put("bootstrap.py", "from fastapi import FastAPI\nfrom orders import router\napp = FastAPI()\napp.include_router(router, prefix='/api')\n".getBytes(StandardCharsets.UTF_8)); return files;
    }

    private static PythonAuthorizationFacts.Operation operation(Map<String, byte[]> files) {
        byte[] raw = files.get("orders.py"); BusinessRelationFacts.Source handler = new BusinessRelationFacts.Source();
        handler.setFile("orders.py"); handler.setSourceSha256(SourceEvidenceBundle.sha256(raw));
        handler.setByteStart(new String(raw, StandardCharsets.UTF_8).indexOf("@router.get")); handler.setByteEndExclusive(raw.length - 1);
        PythonAuthorizationFacts.Operation operation = new PythonAuthorizationFacts.Operation(); operation.setHandlerSource(handler); return operation;
    }
}
