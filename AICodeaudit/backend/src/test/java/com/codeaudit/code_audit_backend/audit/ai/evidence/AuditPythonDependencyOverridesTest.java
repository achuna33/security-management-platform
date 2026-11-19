package com.codeaudit.code_audit_backend.audit.ai.evidence;

import org.junit.jupiter.api.Test;
import java.nio.charset.StandardCharsets;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

class AuditPythonDependencyOverridesTest {
    @Test
    void fullFrozenCatalogueIncludesConfigurationOutsideOriginalImportChain() {
        Map<String, byte[]> files = files(); Map<String, Object> result = check(files);
        assertEquals("PARTIAL", result.get("status")); assertEquals(4, ((List<?>) result.get("moduleSources")).size());
        assertEquals(AuditPythonDependencyOverrides.BOUNDARY, result.get("boundary"));
        assertNotNull(result.get("scriptSha256")); assertNotNull(result.get("catalogueDigest")); assertNotNull(result.get("parserVersion"));
        assertEquals(4, ((Map<?, ?>) result.get("frozenSourceDigests")).size());
        assertEquals("bootstrap.py", ((Map<?, ?>) ((List<?>) result.get("mutations")).get(0)).get("file"));
    }

    @Test
    void cachedResultCopiesCannotRemoveConfigurationSourcesOrDictionaryEntries() {
        Map<String, byte[]> files = files(); AuditPythonDependencyOverrides checker = new AuditPythonDependencyOverrides();
        PythonAuthorizationFacts.Operation operation = operation(files);
        Map<String, Object> result = checker.check(operation, new ArrayList<String>(files.keySet()), files::get);
        ((List<?>) result.get("moduleSources")).clear(); ((List<?>) result.get("sourceOrderTransforms")).clear();
        Map<String, Object> restored = checker.check(operation, new ArrayList<String>(files.keySet()), ignored -> { fail("Frozen result must be cached"); return null; });
        assertEquals(4, ((List<?>) restored.get("moduleSources")).size()); assertEquals(1, ((List<?>) restored.get("sourceOrderTransforms")).size());
    }

    @Test
    void noStaticReferenceDoesNotInventAdditionalSourceRequirementsOrRuntimeAbsenceProof() {
        Map<String, byte[]> files = files(); files.remove("bootstrap.py"); Map<String, Object> result = check(files);
        assertEquals("NO_STATIC_OVERRIDE_REFERENCE", result.get("status")); assertEquals(Collections.emptyList(), result.get("moduleSources"));
        assertFalse(((List<?>) result.get("assumptions")).isEmpty());
    }

    @Test
    void unsafeDuplicateAndTruncatedCataloguesCannotBeTreatedAsCompleteConfigurationScan() {
        Map<String, byte[]> files = files();
        for (String path : Arrays.asList("../host.py", "/host.py", "a//host.py", "a\\host.py", "a/./host.py", "C:host.py")) {
            assertEquals("OVERRIDE_PATH_INVALID", new AuditPythonDependencyOverrides().check(operation(files), Arrays.asList("orders.py", path), ignored -> { fail("Unsafe paths must not be read"); return null; }).get("reasonCode"));
        }
        assertEquals("OVERRIDE_CATALOGUE_INVALID_OR_LIMIT", new AuditPythonDependencyOverrides().check(operation(files), Collections.nCopies(33, "orders.py"), files::get).get("reasonCode"));
        assertEquals("OVERRIDE_CATALOGUE_INVALID_OR_LIMIT", new AuditPythonDependencyOverrides().check(operation(files), Arrays.asList("orders.py", "orders.py"), files::get).get("reasonCode"));
    }

    @Test
    void sourceSizeMissingBytesAndInvalidEncodingRemainUnresolvedWithoutSourceQualification() {
        Map<String, byte[]> files = files(); files.put("alternate.py", new byte[65537]);
        assertEquals("OVERRIDE_SOURCE_BYTES_LIMIT", check(files).get("reasonCode"));
        files = files(); files.put("alternate.py", null);
        assertEquals("OVERRIDE_FROZEN_SOURCE_UNAVAILABLE", check(files).get("reasonCode"));
        files = files(); files.put("alternate.py", new byte[] {(byte) 0xc3, (byte) 0x28});
        Map<String, Object> result = check(files); assertEquals("OVERRIDE_SOURCE_ENCODING_UNSUPPORTED", result.get("reasonCode"));
        assertFalse(result.containsKey("moduleSources"));
    }

    @Test
    void incorrectHandlerDigestOrAnchorsCannotBorrowConfigurationQualification() {
        Map<String, byte[]> files = files(); PythonAuthorizationFacts.Operation operation = operation(files);
        operation.getHandlerSource().setSourceSha256(String.join("", Collections.nCopies(64, "0")));
        assertEquals("OVERRIDE_HANDLER_SOURCE_DIGEST_MISMATCH", new AuditPythonDependencyOverrides().check(operation, new ArrayList<String>(files.keySet()), files::get).get("reasonCode"));
        operation = operation(files); operation.getHandlerSource().setByteStart(0);
        Map<String, Object> result = new AuditPythonDependencyOverrides().check(operation, new ArrayList<String>(files.keySet()), files::get);
        assertEquals("UNRESOLVED", result.get("status")); assertEquals("OVERRIDE_HANDLER_ANCHOR_MISMATCH", result.get("reasonCode"));
    }

    @Test
    void failedParsingAnyScannedModuleDoesNotSilentlyExcludeItsConfiguration() {
        Map<String, byte[]> files = files(); files.put("unparsed.py", "not valid python !".getBytes(StandardCharsets.UTF_8));
        Map<String, Object> result = check(files);
        assertEquals("UNRESOLVED", result.get("status")); assertEquals("OVERRIDE_AST_PARSE_OR_PACKET_UNSUPPORTED", result.get("reasonCode"));
        assertFalse(result.containsKey("moduleSources"));
    }

    @Test
    void totalProcessBudgetCannotBeResetByNewHandlerAnchors() {
        Map<String, byte[]> files = files(); AuditPythonDependencyOverrides checker = new AuditPythonDependencyOverrides();
        PythonAuthorizationFacts.Operation operation = operation(files);
        for (int index = 0; index < 32; index++) {
            operation.getHandlerSource().setByteStart(index);
            assertEquals("UNRESOLVED", checker.check(operation, new ArrayList<String>(files.keySet()), files::get).get("status"));
        }
        operation.getHandlerSource().setByteStart(32);
        assertEquals("OVERRIDE_AST_WORK_BUDGET", checker.check(operation, new ArrayList<String>(files.keySet()), files::get).get("reasonCode"));
    }

    private static Map<String, Object> check(Map<String, byte[]> files) { return new AuditPythonDependencyOverrides().check(operation(files), new ArrayList<String>(files.keySet()), files::get); }

    private static Map<String, byte[]> files() {
        Map<String, byte[]> files = new LinkedHashMap<String, byte[]>();
        files.put("orders.py", "from fastapi import FastAPI, Depends\nfrom identity import subject\napp = FastAPI()\n@app.get('/orders')\ndef handler(user=Depends(subject)):\n    return user\n".getBytes(StandardCharsets.UTF_8));
        files.put("identity.py", "def subject():\n    return 'alpha'\n".getBytes(StandardCharsets.UTF_8));
        files.put("alternate.py", "def replacement():\n    return 'beta'\n".getBytes(StandardCharsets.UTF_8));
        files.put("bootstrap.py", "from orders import app\nfrom identity import subject\nfrom alternate import replacement\napp.dependency_overrides[subject] = replacement\n".getBytes(StandardCharsets.UTF_8)); return files;
    }

    private static PythonAuthorizationFacts.Operation operation(Map<String, byte[]> files) {
        byte[] root = files.get("orders.py"); BusinessRelationFacts.Source handler = new BusinessRelationFacts.Source();
        handler.setFile("orders.py"); handler.setSourceSha256(SourceEvidenceBundle.sha256(root));
        handler.setByteStart(new String(root, StandardCharsets.UTF_8).indexOf("@app.get")); handler.setByteEndExclusive(root.length - 1);
        PythonAuthorizationFacts.Operation operation = new PythonAuthorizationFacts.Operation(); operation.setHandlerSource(handler); return operation;
    }
}
