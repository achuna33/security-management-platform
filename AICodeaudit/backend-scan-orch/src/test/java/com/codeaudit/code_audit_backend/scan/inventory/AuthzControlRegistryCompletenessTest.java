package com.codeaudit.code_audit_backend.scan.inventory;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.zip.*;
import static org.junit.jupiter.api.Assertions.*;

class AuthzControlRegistryCompletenessTest {
    @TempDir Path directory;

    @Test
    void emptyBoundedScanIsNotGlobalAbsenceOfControls() throws Exception {
        AuthzControlRegistry registry = extract(Collections.singletonMap("Plain.java", "class Plain {}"));
        assertEquals("COMPLETE_BOUNDED_SCAN", registry.extractionState());
        assertTrue(registry.isEmpty());
        assertEquals("PARTIAL", AuthzControlRegistry.empty().extractionState());
    }

    @Test
    void perFileLimitRetainsRegistrationsAndReportsPartialExtraction() throws Exception {
        AuthzControlRegistry registry = extract(Collections.singletonMap("Security.java", controls(21)));
        assertEquals(20, registry.registrations().size());
        assertEquals("PARTIAL", registry.extractionState());
        assertTrue(registry.extractionDebts().contains("REGISTRY_PER_FILE_LIMIT:Security.java"));
    }

    @Test
    void totalLimitDoesNotBecomeACompleteRegistry() throws Exception {
        Map<String, String> files = new LinkedHashMap<String, String>();
        for (int index = 0; index < 11; index++) files.put("Security" + index + ".java", controls(20));
        AuthzControlRegistry registry = extract(files);
        assertEquals(200, registry.registrations().size());
        assertTrue(registry.extractionDebts().contains("REGISTRY_TOTAL_LIMIT"));
    }

    @Test
    void truncatedSourceAndAmbiguousMembersAreExplicitDebts() throws Exception {
        Map<String, String> files = new LinkedHashMap<String, String>();
        files.put("../Security.java", controls(1));
        files.put("Large.java", controls(1) + String.join("", Collections.nCopies(600000, " ")));
        AuthzControlRegistry registry = extract(files);
        assertTrue(registry.extractionDebts().contains("REGISTRY_MEMBER_AMBIGUOUS:../Security.java"));
        assertTrue(registry.extractionDebts().contains("REGISTRY_SOURCE_TRUNCATED:Large.java"));
        assertEquals("PARTIAL", registry.extractionState());
        assertEquals(1, registry.registrations().size());
    }

    @Test
    void scanLimitIsIndependentOfFindingAnyRegistrations() throws Exception {
        Map<String, String> files = new LinkedHashMap<String, String>();
        for (int index = 0; index < 10001; index++) files.put("files/" + index + ".txt", "");
        AuthzControlRegistry registry = extract(files);
        assertTrue(registry.isEmpty()); assertTrue(registry.extractionDebts().contains("REGISTRY_SCAN_LIMIT"));
    }

    private String controls(int count) {
        StringBuilder source = new StringBuilder("class Security { void register() {\n");
        for (int index = 0; index < count; index++) source.append("registry.addInterceptor(control).addPathPatterns(\"/api/**\");\n");
        return source.append("} }").toString();
    }

    private AuthzControlRegistry extract(Map<String, String> files) throws Exception {
        Path archive = directory.resolve("source.zip");
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(archive))) {
            for (Map.Entry<String, String> file : files.entrySet()) {
                output.putNextEntry(new ZipEntry(file.getKey()));
                output.write(file.getValue().getBytes(StandardCharsets.UTF_8)); output.closeEntry();
            }
        }
        try (ZipFile zip = new ZipFile(archive.toFile())) { return AuthzControlRegistry.extractZip(zip); }
    }
}
