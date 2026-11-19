package com.codeaudit.code_audit_backend.audit.ai.evidence;

import org.junit.jupiter.api.Test;
import java.nio.charset.StandardCharsets;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

class AuditPythonDiscoveryIndexTest {
    @Test
    void sourcesWithoutWorkerSeedsProduceAFullCandidateIndex() {
        Map<String, byte[]> files = files();
        Map<String, Object> result = new AuditPythonDiscoveryIndex().check(new ArrayList<String>(files.keySet()), files::get);
        assertEquals("PARTIAL", result.get("status")); assertEquals(AuditPythonDiscoveryIndex.VERSION, result.get("version"));
        assertEquals(1, ((List<?>) result.get("routeCandidates")).size()); assertEquals(1, ((List<?>) result.get("operationCandidates")).size());
        assertEquals(2, ((List<?>) result.get("readableModuleSources")).size()); assertNotNull(result.get("scriptSha256"));
    }

    @Test
    void unsafeAndDuplicateCataloguesDoNotReadSources() {
        for (String path : Arrays.asList("../escape.py", "/absolute.py", "./orders.py", "nested//orders.py", "C:/x.py", "back\\slash.py", "nul\u0000.py")) {
            assertEquals("COVERAGE_SOURCE_PATH_INVALID", new AuditPythonDiscoveryIndex().check(Arrays.asList(path), ignored -> { fail("Unsafe source must not be read"); return null; }).get("reasonCode"));
        }
        assertEquals("COVERAGE_PYTHON_CATALOGUE_INVALID_OR_LIMIT", new AuditPythonDiscoveryIndex().check(Arrays.asList("orders.py", "orders.py"), files()::get).get("reasonCode"));
        assertEquals("COVERAGE_PYTHON_CATALOGUE_INVALID_OR_LIMIT", new AuditPythonDiscoveryIndex().check(Collections.nCopies(33, "orders.py"), files()::get).get("reasonCode"));
    }

    @Test
    void emptyCatalogueIsNotAnEmptyEnumeratedDomain() {
        Map<String, Object> result = new AuditPythonDiscoveryIndex().check(Collections.emptyList(), ignored -> null);
        assertEquals("UNRESOLVED", result.get("status")); assertEquals("COVERAGE_NO_PYTHON_SOURCES", result.get("reasonCode"));
        assertFalse(result.containsKey("routeCandidates"));
    }

    @Test
    void encodingAndSourceLimitsNeverBecomeSuccessfulEmptySets() {
        Map<String, byte[]> files = files(); files.put("orders.py", new byte[] {(byte) 0xc3, (byte) 0x28});
        assertEquals("COVERAGE_SOURCE_ENCODING_UNSUPPORTED", new AuditPythonDiscoveryIndex().check(new ArrayList<String>(files.keySet()), files::get).get("reasonCode"));
        files.put("orders.py", new byte[65537]);
        assertEquals("COVERAGE_SOURCE_BYTES_LIMIT", new AuditPythonDiscoveryIndex().check(new ArrayList<String>(files.keySet()), files::get).get("reasonCode"));
        files.put("orders.py", null);
        assertEquals("COVERAGE_FROZEN_SOURCE_UNAVAILABLE_OR_LIMITED", new AuditPythonDiscoveryIndex().check(new ArrayList<String>(files.keySet()), files::get).get("reasonCode"));
    }

    @Test
    void parseFailuresRetainReadableSourceObligationsForInvestigation() {
        Map<String, byte[]> files = files(); files.put("broken.py", "not valid Python !".getBytes(StandardCharsets.UTF_8));
        Map<String, Object> result = new AuditPythonDiscoveryIndex().check(new ArrayList<String>(files.keySet()), files::get);
        assertEquals("UNRESOLVED", result.get("status")); assertEquals(3, ((List<?>) result.get("readableModuleSources")).size());
        assertFalse(result.containsKey("routeCandidates"));
    }

    @Test
    void unicodeCrLfAndEmptyPackageFilesPreserveExactByteAndUtf16Coordinates() {
        Map<String, byte[]> files = files(); files.put("empty.py", new byte[0]);
        files.put("orders.py", ("label = \"😀\"\r\n" + new String(files.get("orders.py"), StandardCharsets.UTF_8).replace("\n", "\r\n")).getBytes(StandardCharsets.UTF_8));
        Map<String, Object> result = new AuditPythonDiscoveryIndex().check(new ArrayList<String>(files.keySet()), files::get);
        assertEquals("PARTIAL", result.get("status")); assertEquals(2, ((List<?>) result.get("readableModuleSources")).size());
        for (Object raw : (List<?>) result.get("readableModuleSources")) {
            Map<?, ?> source = (Map<?, ?>) raw;
            assertEquals(SourceEvidenceBundle.sha256(files.get(source.get("file"))), source.get("sourceSha256"));
            assertEquals(files.get(source.get("file")).length, source.get("byteEndExclusive"));
        }
    }

    private static Map<String, byte[]> files() {
        Map<String, byte[]> files = new LinkedHashMap<String, byte[]>();
        files.put("orders.py", "from fastapi import APIRouter\nrouter = APIRouter()\n@router.get('/orders')\ndef handler(session):\n    return session.execute(query)\n".getBytes(StandardCharsets.UTF_8));
        files.put("bootstrap.py", "from fastapi import FastAPI\nfrom orders import router\napp = FastAPI()\napp.include_router(router)\n".getBytes(StandardCharsets.UTF_8));
        return files;
    }
}
