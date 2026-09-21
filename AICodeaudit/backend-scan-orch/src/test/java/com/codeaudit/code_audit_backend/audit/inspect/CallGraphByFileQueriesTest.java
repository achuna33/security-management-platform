package com.codeaudit.code_audit_backend.audit.inspect;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CallGraphByFileQueriesTest {

    @Test
    void pathAndLanguageHelpersStayStable() {
        assertEquals("a/b/c.go", CallGraphByFileQueries.normalizeEntryPath("/a/b/c.go"));
        assertEquals("a/b/c.go", CallGraphByFileQueries.normalizeEntryPath(".//a/b/c.go"));
        assertEquals("c.go", CallGraphByFileQueries.basenameOf("a/b/c.go"));
        assertEquals("go", CallGraphByFileQueries.resolveCallGraphLanguage(null, "x/y/repo.go"));
        assertEquals("java", CallGraphByFileQueries.resolveCallGraphLanguage(null, "a/b/C.class"));
        assertEquals("php", CallGraphByFileQueries.resolveCallGraphLanguage(null, "app/Http/UserController.php"));
        assertEquals("com.example.Svc",
                CallGraphByFileQueries.entryNameToJvmClassName("BOOT-INF/classes/com/example/Svc.class"));
    }

    @Test
    void inspectDelegatesHelpersAndCypherKeepsPendingFilter() {
        assertEquals(CallGraphByFileQueries.normalizeEntryPath("/x.go"),
                EngineInspectService.normalizeEntryPath("/x.go"));
        assertEquals(CallGraphByFileQueries.resolveCallGraphLanguage(null, "a.php"),
                EngineInspectService.resolveCallGraphLanguage(null, "a.php"));
        assertEquals(CallGraphByFileQueries.entryNameToJvmClassName("com/example/Svc.java"),
                EngineInspectService.entryNameToJvmClassName("com/example/Svc.java"));
        String byFile = CallGraphByFileQueries.FILE_CALL_GRAPH_BY_FILE;
        assertEquals(3, count(byFile, "pendingGraphBuildNew"));
        assertTrue(CallGraphByFileQueries.JAVA_CALL_GRAPH_BY_CLASS.contains("m.className = $className"));
        assertTrue(CallGraphByFileQueries.FILE_UNIQUE_FILE_BY_BASENAME.contains("ENDS WITH"));
    }

    private static int count(String haystack, String needle) {
        int n = 0;
        int from = 0;
        while (true) {
            int at = haystack.indexOf(needle, from);
            if (at < 0) {
                return n;
            }
            n++;
            from = at + needle.length();
        }
    }
}
