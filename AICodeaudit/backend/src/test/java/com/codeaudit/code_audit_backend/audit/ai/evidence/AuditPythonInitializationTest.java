package com.codeaudit.code_audit_backend.audit.ai.evidence;

import org.junit.jupiter.api.Test;
import java.nio.charset.StandardCharsets;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

class AuditPythonInitializationTest {
    @Test
    void isolatedRunnerReturnsRootHypothesesAndCompleteFrozenModules() {
        Map<String, byte[]> files = files(); Map<String, Object> result = check(files);
        assertEquals("PARTIAL", result.get("status"));
        assertEquals(AuditPythonInitialization.VERSION, result.get("version"));
        assertEquals(AuditPythonInitialization.BOUNDARY, result.get("boundary"));
        assertNotNull(result.get("scriptSha256")); assertNotNull(result.get("parserVersion"));
        assertEquals(2, ((List<?>) result.get("moduleSources")).size());
        assertEquals(2, ((List<?>) result.get("scenarios")).size());
        for (Object raw : (List<?>) result.get("scenarios")) {
            Map<?, ?> scenario = (Map<?, ?>) raw;
            assertEquals("IMPORT_MODULE_HYPOTHESIS", scenario.get("rootMode"));
            assertTrue(((List<?>) scenario.get("reasonCodes")).contains("INITIALIZATION_ROOT_IS_IMPORT_HYPOTHESIS_NOT_DEPLOYMENT_EVIDENCE"));
        }
    }

    @Test
    void cachedResultsAreIndependentAndBootstrapChangesRecomputeTheirIdentity() {
        Map<String, byte[]> files = files(); AuditPythonInitialization checker = new AuditPythonInitialization();
        PythonAuthorizationFacts.Operation operation = operation(files);
        Map<String, Object> result = checker.check(operation, new ArrayList<String>(files.keySet()), files::get);
        Object oldDigests = result.get("frozenSourceDigests");
        ((List<?>) result.get("scenarios")).clear();
        assertEquals(2, ((List<?>) checker.check(operation, new ArrayList<String>(files.keySet()), files::get).get("scenarios")).size());
        files.put("bootstrap.py", "from orders import handler\nchanged=1\n".getBytes(StandardCharsets.UTF_8));
        Map<String, Object> changed = checker.check(operation, new ArrayList<String>(files.keySet()), files::get);
        assertEquals("PARTIAL", changed.get("status")); assertNotEquals(oldDigests, changed.get("frozenSourceDigests"));
    }

    @Test
    void missingUnsafeAndOversizedCatalogueNeverAcquiresInitializationQualification() {
        Map<String, byte[]> files = files(); PythonAuthorizationFacts.Operation operation = operation(files);
        for (String path : Arrays.asList("../escape.py", "/absolute.py", "nested//orders.py", "back\\slash.py", "C:/root.py")) {
            assertEquals("INITIALIZATION_PATH_INVALID", new AuditPythonInitialization().check(operation, Arrays.asList("orders.py", path), ignored -> { fail("Unsafe source read"); return null; }).get("reasonCode"));
        }
        assertEquals("INITIALIZATION_CATALOGUE_INVALID_OR_LIMIT", new AuditPythonInitialization().check(operation, Collections.nCopies(33, "orders.py"), files::get).get("reasonCode"));
        assertEquals("INITIALIZATION_FROZEN_SOURCE_UNAVAILABLE", new AuditPythonInitialization().check(operation, new ArrayList<String>(files.keySet()), ignored -> null).get("reasonCode"));
        assertEquals("INITIALIZATION_FROZEN_ARCHIVE_UNAVAILABLE", new AuditPythonInitialization().check(operation, (com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession) null, files::get).get("reasonCode"));
    }

    @Test
    void wrongHandlerDigestAndAnchorAreRejected() {
        Map<String, byte[]> files = files(); PythonAuthorizationFacts.Operation operation = operation(files);
        operation.getHandlerSource().setSourceSha256(String.join("", Collections.nCopies(64, "0")));
        assertEquals("INITIALIZATION_HANDLER_SOURCE_DIGEST_MISMATCH", new AuditPythonInitialization().check(operation, new ArrayList<String>(files.keySet()), files::get).get("reasonCode"));
        operation = operation(files); operation.getHandlerSource().setByteStart(0);
        assertEquals("INITIALIZATION_HANDLER_ANCHOR_MISMATCH", new AuditPythonInitialization().check(operation, new ArrayList<String>(files.keySet()), files::get).get("reasonCode"));
    }

    @Test
    void sourceLimitsEncodingAndSyntaxRemainExplicit() {
        Map<String, byte[]> files = files(); files.put("bootstrap.py", new byte[65537]);
        assertEquals("INITIALIZATION_SOURCE_BYTES_LIMIT", check(files).get("reasonCode"));
        files = files(); files.put("bootstrap.py", new byte[] {(byte) 0xc3, (byte) 0x28});
        assertEquals("INITIALIZATION_SOURCE_ENCODING_UNSUPPORTED", check(files).get("reasonCode"));
        files = files(); files.put("bootstrap.py", "not python !".getBytes(StandardCharsets.UTF_8));
        assertEquals("INITIALIZATION_AST_PARSE_OR_PACKET_UNSUPPORTED", check(files).get("reasonCode"));
    }

    @Test
    void conditionalInitializationKeepsPrefixAndCannotInventLaterEvents() {
        Map<String, byte[]> files = files();
        files.put("bootstrap.py", "before=1\nif dynamic:\n    hidden=1\nafter=1\n".getBytes(StandardCharsets.UTF_8));
        Map<String, Object> result = check(files);
        Map<?, ?> scenario = (Map<?, ?>) ((List<?>) result.get("scenarios")).stream().map(raw -> (Map<?, ?>) raw).filter(row -> "bootstrap.py".equals(row.get("rootFile"))).findFirst().get();
        assertEquals(Boolean.TRUE, scenario.get("prefixOnly"));
        assertFalse(((List<?>) scenario.get("events")).stream().map(raw -> (Map<?, ?>) raw).anyMatch(event -> "after".equals(event.get("name"))));
    }

    private static Map<String, Object> check(Map<String, byte[]> files) {
        return new AuditPythonInitialization().check(operation(files), new ArrayList<String>(files.keySet()), files::get);
    }

    private static Map<String, byte[]> files() {
        Map<String, byte[]> files = new LinkedHashMap<String, byte[]>();
        files.put("orders.py", "from fastapi import APIRouter\nrouter=APIRouter()\n@router.get('/orders')\ndef handler():\n    return 1\n".getBytes(StandardCharsets.UTF_8));
        files.put("bootstrap.py", "from fastapi import FastAPI\nfrom orders import router\napp=FastAPI()\napp.include_router(router)\n".getBytes(StandardCharsets.UTF_8));
        return files;
    }

    private static PythonAuthorizationFacts.Operation operation(Map<String, byte[]> files) {
        byte[] raw = files.get("orders.py"); BusinessRelationFacts.Source source = new BusinessRelationFacts.Source();
        source.setFile("orders.py"); source.setSourceSha256(SourceEvidenceBundle.sha256(raw));
        source.setByteStart(new String(raw, StandardCharsets.UTF_8).indexOf("@router.get")); source.setByteEndExclusive(raw.length - 1);
        PythonAuthorizationFacts.Operation operation = new PythonAuthorizationFacts.Operation(); operation.setHandlerSource(source); return operation;
    }
}
