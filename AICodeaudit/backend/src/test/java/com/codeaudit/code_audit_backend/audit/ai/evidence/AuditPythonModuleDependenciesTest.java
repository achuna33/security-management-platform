package com.codeaudit.code_audit_backend.audit.ai.evidence;

import org.junit.jupiter.api.Test;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;
import static org.junit.jupiter.api.Assertions.*;

class AuditPythonModuleDependenciesTest {
    @Test
    void readsOnlyFrozenRequestedModulesAndReturnsFullSourceDigests() {
        Map<String, byte[]> files = files(); AtomicInteger reads = new AtomicInteger();
        Map<String, Object> result = new AuditPythonModuleDependencies().check(operation(files), new ArrayList<String>(files.keySet()), path -> { reads.incrementAndGet(); return files.get(path); });
        assertEquals("PARTIAL", result.get("status")); assertEquals(2, reads.get());
        assertEquals(2, ((List<?>) result.get("moduleSources")).size());
        assertEquals(SourceEvidenceBundle.sha256(files.get("identity.py")), ((Map<?, ?>) result.get("frozenSourceDigests")).get("identity.py"));
        assertNotNull(result.get("scriptSha256")); assertNotNull(result.get("parserVersion")); assertNotNull(result.get("catalogueDigest"));
        assertEquals(AuditPythonModuleDependencies.BOUNDARY, result.get("boundary"));
    }

    @Test
    void cachedResultsAreDeepCopiedAndDoNotExposeMutableQualifications() {
        Map<String, byte[]> files = files(); AuditPythonModuleDependencies checker = new AuditPythonModuleDependencies();
        PythonAuthorizationFacts.Operation operation = operation(files);
        Map<String, Object> result = checker.check(operation, new ArrayList<String>(files.keySet()), files::get);
        ((List<?>) result.get("moduleSources")).clear();
        assertEquals(2, ((List<?>) checker.check(operation, new ArrayList<String>(files.keySet()), files::get).get("moduleSources")).size());
    }

    @Test
    void missingModuleInArchiveNeverInvokesAnExternalReader() {
        Map<String, byte[]> files = files(); AtomicInteger reads = new AtomicInteger();
        Map<String, Object> result = new AuditPythonModuleDependencies().check(operation(files), Collections.singletonList("orders.py"), path -> { reads.incrementAndGet(); return files.get(path); });
        assertEquals("PARTIAL", result.get("status")); assertEquals(1, reads.get());
        assertTrue(((List<?>) result.get("reasonCodes")).contains("MODULE_NOT_FOUND_AT_FROZEN_ROOT"));
    }

    @Test
    void sourceReaderFailureCannotProduceSuccessfulModuleQualification() {
        Map<String, byte[]> files = files();
        Map<String, Object> result = new AuditPythonModuleDependencies().check(operation(files), new ArrayList<String>(files.keySet()), path -> "orders.py".equals(path) ? files.get(path) : null);
        assertEquals("UNRESOLVED", result.get("status")); assertEquals("MODULE_FROZEN_SOURCE_UNAVAILABLE", result.get("reasonCode"));
        assertFalse(result.containsKey("moduleSources"));
    }

    @Test
    void sourceDigestMismatchAndMissingRootCannotBorrowOtherAnchors() {
        Map<String, byte[]> files = files(); PythonAuthorizationFacts.Operation operation = operation(files);
        operation.getHandlerSource().setSourceSha256(String.join("", Collections.nCopies(64, "0")));
        assertEquals("MODULE_SOURCE_DIGEST_MISMATCH", new AuditPythonModuleDependencies().check(operation, new ArrayList<String>(files.keySet()), files::get).get("reasonCode"));
        assertEquals("MODULE_HANDLER_OUTSIDE_CATALOGUE", new AuditPythonModuleDependencies().check(operation, Collections.singletonList("identity.py"), files::get).get("reasonCode"));
    }

    @Test
    void unsafeDuplicateAndOversizedCataloguesAreRejectedBeforeReadingSources() {
        Map<String, byte[]> files = files();
        for (String path : Arrays.asList("../identity.py", "/identity.py", "a//identity.py", "a/./identity.py", "a\\identity.py", "C:identity.py")) {
            assertEquals("MODULE_PATH_INVALID", new AuditPythonModuleDependencies().check(operation(files), Arrays.asList("orders.py", path), ignored -> { fail("Unsafe paths must not read sources"); return null; }).get("reasonCode"));
        }
        assertEquals("MODULE_CATALOGUE_INVALID_OR_LIMIT", new AuditPythonModuleDependencies().check(operation(files), Arrays.asList("orders.py", "orders.py"), files::get).get("reasonCode"));
        assertEquals("MODULE_CATALOGUE_INVALID_OR_LIMIT", new AuditPythonModuleDependencies().check(operation(files), Collections.nCopies(513, "orders.py"), files::get).get("reasonCode"));
    }

    @Test
    void perReaderSubprocessBudgetDoesNotResetWithNewHandlerKeys() {
        Map<String, byte[]> files = files(); AuditPythonModuleDependencies checker = new AuditPythonModuleDependencies();
        PythonAuthorizationFacts.Operation operation = operation(files);
        assertEquals("PARTIAL", checker.check(operation, new ArrayList<String>(files.keySet()), files::get).get("status"));
        for (int index = 1; index <= 30; index++) {
            operation.getHandlerSource().setByteStart(index);
            assertEquals("UNRESOLVED", checker.check(operation, new ArrayList<String>(files.keySet()), files::get).get("status"));
        }
        operation.getHandlerSource().setByteStart(31);
        assertEquals("MODULE_AST_WORK_BUDGET", checker.check(operation, new ArrayList<String>(files.keySet()), files::get).get("reasonCode"));
    }

    @Test
    void frozenFileSizeLimitDoesNotTruncateAndClaimCompleteModuleSources() {
        Map<String, byte[]> files = files(); files.put("identity.py", new byte[65537]);
        assertEquals("MODULE_SOURCE_EMPTY_OR_LIMIT", new AuditPythonModuleDependencies().check(operation(files), new ArrayList<String>(files.keySet()), files::get).get("reasonCode"));
    }

    @Test
    void emptyPackageInitializerIsFrozenAndHasNoFabricatedNonemptyEvidenceRange() {
        Map<String, byte[]> files = new LinkedHashMap<String, byte[]>();
        for (Map.Entry<String, byte[]> file : files().entrySet()) files.put("app/" + file.getKey(), file.getValue());
        files.put("app/orders.py", new String(files.get("app/orders.py"), StandardCharsets.UTF_8).replace("from identity import", "from .identity import").getBytes(StandardCharsets.UTF_8));
        files.put("app/__init__.py", new byte[0]);
        Map<String, byte[]> root = new HashMap<String, byte[]>(); root.put("orders.py", files.get("app/orders.py"));
        PythonAuthorizationFacts.Operation operation = operation(root); operation.getHandlerSource().setFile("app/orders.py");
        Map<String, Object> result = new AuditPythonModuleDependencies().check(operation, new ArrayList<String>(files.keySet()), files::get);
        assertEquals("PARTIAL", result.get("status")); assertEquals(2, ((List<?>) result.get("moduleSources")).size());
        assertEquals(SourceEvidenceBundle.sha256(new byte[0]), ((Map<?, ?>) result.get("frozenSourceDigests")).get("app/__init__.py"));
    }

    private static Map<String, byte[]> files() {
        Map<String, byte[]> result = new LinkedHashMap<String, byte[]>();
        result.put("orders.py", "from fastapi import Depends\nfrom identity import subject\ndef handler(user=Depends(subject)):\n    return user\n".getBytes(StandardCharsets.UTF_8));
        result.put("identity.py", "TOKENS = {'alpha': 'tenant-a'}\ndef subject():\n    return TOKENS\n".getBytes(StandardCharsets.UTF_8)); return result;
    }

    private static PythonAuthorizationFacts.Operation operation(Map<String, byte[]> files) {
        byte[] root = files.get("orders.py"); BusinessRelationFacts.Source handler = new BusinessRelationFacts.Source();
        handler.setFile("orders.py"); handler.setSourceSha256(SourceEvidenceBundle.sha256(root));
        handler.setByteStart(new String(root, StandardCharsets.UTF_8).indexOf("def handler")); handler.setByteEndExclusive(root.length - 1);
        PythonAuthorizationFacts.Operation operation = new PythonAuthorizationFacts.Operation(); operation.setHandlerSource(handler); return operation;
    }
}
