package com.codeaudit.code_audit_backend.analysis.aimem;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Runtime receipt tests for the machine-verifiable audit pass ledger. */
class PiAgentPassLedgerTest {

    private static final String[] PASSES = {
            "inventory", "entrypoints-authz", "injections-dataflow", "files-boundaries",
            "business-state", "configuration-deployment", "sinks-callers", "independent-review"
    };

    @TempDir
    Path tempDir;

    @Test
    void modelCannotCloseCompleteWithOnlyReviewPassNames() throws Exception {
        Path source = tempDir.resolve("A.java");
        Files.write(source, "class A { void run() {} }\n".getBytes(StandardCharsets.UTF_8));
        PiAgentTools tools = new PiAgentTools(tempDir, PiSkillCatalog.load(null), 2000, 10);
        tools.execute(PiAgentTools.FIND, "{\"path\":\"/target\"}");
        tools.execute(PiAgentTools.READ, "{\"path\":\"/target/A.java\"}");
        tools.setFinalTurn(true);

        String result = tools.execute(PiAgentTools.SUBMIT,
                "{\"findings\":[],\"auditSummary\":" + completeSummary() + "}");

        assertTrue(result.startsWith("accepted"), result);
        assertEquals("PARTIAL", tools.auditSummary().get("status"));
        assertTrue(((List<?>) tools.auditSummary().get("passLedger")).size() == PASSES.length);
        assertTrue(((List<?>) tools.auditSummary().get("reviewPasses")).isEmpty());
    }

    @Test
    void completeRequiresReceiptsFromAllEightPasses() throws Exception {
        Files.write(tempDir.resolve("A.java"), "class A { void run() {} }\n".getBytes(StandardCharsets.UTF_8));
        PiAgentTools tools = new PiAgentTools(tempDir, PiSkillCatalog.load(null), 2000, 10);
        String find = tools.execute(PiAgentTools.FIND, "{\"path\":\"/target\"}");
        String read = tools.execute(PiAgentTools.READ, "{\"path\":\"/target/A.java\"}");
        String grep = tools.execute(PiAgentTools.GREP,
                "{\"pattern\":\"class\",\"path\":\"/target\"}");
        String findReceipt = receipt(find);
        String readReceipt = receipt(read);
        String grepReceipt = receipt(grep);

        for (String pass : PASSES) {
            String ids = "inventory".equals(pass) ? "[\"" + findReceipt + "\"]"
                    : "independent-review".equals(pass)
                    ? "[\"" + readReceipt + "\",\"" + grepReceipt + "\"]"
                    : "[\"" + readReceipt + "\",\"" + grepReceipt + "\"]";
            String accepted = tools.execute(PiAgentTools.AUDIT_PASS,
                    "{\"passId\":\"" + pass + "\",\"receiptIds\":" + ids
                            + ",\"note\":\"reviewed evidence\",\"scope\":"
                            + scopeFor(pass) + "}");
            assertTrue(accepted.startsWith("accepted audit pass"), accepted);
        }

        tools.setFinalTurn(true);
        String result = tools.execute(PiAgentTools.SUBMIT,
                "{\"findings\":[],\"auditSummary\":" + completeSummary() + "}");
        assertTrue(result.startsWith("accepted"), result);
        assertEquals("COMPLETE", tools.auditSummary().get("status"));
        assertEquals(PASSES.length, ((List<?>) tools.auditSummary().get("reviewPasses")).size());
        assertEquals(PASSES.length, ((List<?>) tools.auditSummary().get("passLedger")).size());
    }

    @Test
    void passRejectsReceiptPathOutsideUnfilteredInventory() throws Exception {
        Files.write(tempDir.resolve("A.java"), "class A {}\n".getBytes(StandardCharsets.UTF_8));
        PiAgentTools tools = new PiAgentTools(tempDir, PiSkillCatalog.load(null), 2000, 10);
        String read = tools.execute(PiAgentTools.READ, "{\"path\":\"/target/A.java\"}");
        String rejected = tools.execute(PiAgentTools.AUDIT_PASS,
                "{\"passId\":\"entrypoints-authz\",\"receiptIds\":[\""
                        + receipt(read) + "\"],\"note\":\"entry review\"}");
        assertTrue(rejected.contains("unfiltered find inventory"), rejected);
    }

    @Test
    void completeFindingRequiresEvidenceLocationCoveredByRead() throws Exception {
        Files.write(tempDir.resolve("A.java"), "class A { void run() {} }\n".getBytes(StandardCharsets.UTF_8));
        Files.write(tempDir.resolve("B.java"), "class B {}\n".getBytes(StandardCharsets.UTF_8));
        PiAgentTools tools = new PiAgentTools(tempDir, PiSkillCatalog.load(null), 2000, 10);
        String find = tools.execute(PiAgentTools.FIND, "{\"path\":\"/target\"}");
        String read = tools.execute(PiAgentTools.READ, "{\"path\":\"/target/B.java\"}");
        String grep = tools.execute(PiAgentTools.GREP, "{\"pattern\":\"class\",\"path\":\"/target\"}");
        // The finding points at a real file, but no read receipt exists for A.java.
        closePasses(tools, find, read, grep);
        tools.setFinalTurn(true);
        String result = tools.execute(PiAgentTools.SUBMIT,
                "{\"findings\":[" + finding(7) + "],\"auditSummary\":" + completeSummary() + "}");
        assertTrue(result.startsWith("accepted"), result);
        assertEquals("PARTIAL", tools.auditSummary().get("status"));
        java.util.Map<?, ?> semantic = (java.util.Map<?, ?>) tools.auditSummary().get("semanticCoverage");
        assertEquals("OPEN", semantic.get("status"));
        assertTrue(((List<?>) semantic.get("unresolved")).size() > 0);
    }

    @Test
    void completeFindingKeepsClosedSemanticCoverageAfterRead() throws Exception {
        Files.write(tempDir.resolve("A.java"), "class A { void run() {} }\n".getBytes(StandardCharsets.UTF_8));
        PiAgentTools tools = new PiAgentTools(tempDir, PiSkillCatalog.load(null), 2000, 10);
        String find = tools.execute(PiAgentTools.FIND, "{\"path\":\"/target\"}");
        String read = tools.execute(PiAgentTools.READ, "{\"path\":\"/target/A.java\"}");
        String grep = tools.execute(PiAgentTools.GREP, "{\"pattern\":\"class\",\"path\":\"/target\"}");
        closePasses(tools, find, read, grep);
        tools.setFinalTurn(true);
        String result = tools.execute(PiAgentTools.SUBMIT,
                "{\"findings\":[" + finding(1) + "],\"auditSummary\":" + completeSummary() + "}");
        assertTrue(result.startsWith("accepted"), result);
        assertEquals("COMPLETE", tools.auditSummary().get("status"));
        java.util.Map<?, ?> semantic = (java.util.Map<?, ?>) tools.auditSummary().get("semanticCoverage");
        assertEquals("CLOSED", semantic.get("status"));
        java.util.Map<?, ?> observed = (java.util.Map<?, ?>) semantic.get("observed");
        assertEquals(1, ((Number) observed.get("coveredLocationCount")).intValue());
    }

    @Test
    void completeCannotCloseWhenSemanticDimensionsWereOmitted() throws Exception {
        Files.write(tempDir.resolve("A.java"), "class A { void run() {} }\n".getBytes(StandardCharsets.UTF_8));
        PiAgentTools tools = new PiAgentTools(tempDir, PiSkillCatalog.load(null), 2000, 10);
        String find = tools.execute(PiAgentTools.FIND, "{\"path\":\"/target\"}");
        String read = tools.execute(PiAgentTools.READ, "{\"path\":\"/target/A.java\"}");
        String grep = tools.execute(PiAgentTools.GREP, "{\"pattern\":\"class\",\"path\":\"/target\"}");
        closePassesWithoutScope(tools, find, read, grep);
        tools.setFinalTurn(true);

        String result = tools.execute(PiAgentTools.SUBMIT,
                "{\"findings\":[],\"auditSummary\":" + completeSummary() + "}");
        assertTrue(result.startsWith("accepted"), result);
        assertEquals("PARTIAL", tools.auditSummary().get("status"));
        java.util.Map<?, ?> semantic = (java.util.Map<?, ?>) tools.auditSummary().get("semanticCoverage");
        assertEquals("OPEN", semantic.get("status"));
        assertTrue(((List<?>) semantic.get("unresolved")).toString().contains("scope-missing"));
    }

    @Test
    void nonZeroSemanticCountersRequireReadBackedScopeRows() throws Exception {
        Files.write(tempDir.resolve("A.java"), "class A { void run() {} }\n".getBytes(StandardCharsets.UTF_8));
        PiAgentTools tools = new PiAgentTools(tempDir, PiSkillCatalog.load(null), 2000, 10);
        String find = tools.execute(PiAgentTools.FIND, "{\"path\":\"/target\"}");
        String read = tools.execute(PiAgentTools.READ, "{\"path\":\"/target/A.java\"}");
        String grep = tools.execute(PiAgentTools.GREP, "{\"pattern\":\"class\",\"path\":\"/target\"}");
        closePasses(tools, find, read, grep);
        tools.setFinalTurn(true);
        String summary = completeSummary().replace("\"entriesDiscovered\":0", "\"entriesDiscovered\":1")
                .replace("\"entriesReviewed\":0", "\"entriesReviewed\":1");
        String result = tools.execute(PiAgentTools.SUBMIT,
                "{\"findings\":[],\"auditSummary\":" + summary + "}");
        assertTrue(result.startsWith("accepted"), result);
        assertEquals("PARTIAL", tools.auditSummary().get("status"));
        java.util.Map<?, ?> semantic = (java.util.Map<?, ?>) tools.auditSummary().get("semanticCoverage");
        assertTrue(((List<?>) semantic.get("unresolved")).toString().contains("scope-count"));
    }

    @Test
    void semanticScopeRowMustBeInsideReadRange() throws Exception {
        Files.write(tempDir.resolve("A.java"), "class A {}\n".getBytes(StandardCharsets.UTF_8));
        PiAgentTools tools = new PiAgentTools(tempDir, PiSkillCatalog.load(null), 2000, 10);
        String find = tools.execute(PiAgentTools.FIND, "{\"path\":\"/target\"}");
        String read = tools.execute(PiAgentTools.READ, "{\"path\":\"/target/A.java\"}");
        String accepted = tools.execute(PiAgentTools.AUDIT_PASS,
                "{\"passId\":\"entrypoints-authz\",\"receiptIds\":[\"" + receipt(read)
                        + "\"],\"note\":\"entry\",\"scope\":{\"dimensions\":[\"entries\"],"
                        + "\"entries\":[{\"id\":\"route-1\",\"path\":\"A.java\",\"line\":99}]}}");
        assertTrue(accepted.contains("outside a complete read range"), accepted);
        assertTrue(find.contains("receiptId="));
    }

    @Test
    void readBackedSemanticRowsCanCloseNonZeroCoverage() throws Exception {
        Files.write(tempDir.resolve("A.java"), "class A { void run() {} }\n".getBytes(StandardCharsets.UTF_8));
        PiAgentTools tools = new PiAgentTools(tempDir, PiSkillCatalog.load(null), 2000, 10);
        String find = tools.execute(PiAgentTools.FIND, "{\"path\":\"/target\"}");
        String read = tools.execute(PiAgentTools.READ, "{\"path\":\"/target/A.java\"}");
        String grep = tools.execute(PiAgentTools.GREP, "{\"pattern\":\"class\",\"path\":\"/target\"}");
        closePassesWithRows(tools, find, read, grep);
        tools.setFinalTurn(true);
        String summary = completeSummary()
                .replace("\"entriesDiscovered\":0", "\"entriesDiscovered\":1")
                .replace("\"entriesReviewed\":0", "\"entriesReviewed\":1")
                .replace("\"branchesDiscovered\":0", "\"branchesDiscovered\":1")
                .replace("\"branchesReviewed\":0", "\"branchesReviewed\":1")
                .replace("\"sinksDiscovered\":0", "\"sinksDiscovered\":1")
                .replace("\"sinksReviewed\":0", "\"sinksReviewed\":1")
                .replace("\"callersReconciled\":0", "\"callersReconciled\":1");
        String result = tools.execute(PiAgentTools.SUBMIT,
                "{\"findings\":[],\"auditSummary\":" + summary + "}");
        assertTrue(result.startsWith("accepted"), result);
        assertEquals("COMPLETE", tools.auditSummary().get("status"));
    }

    private static String finding(int line) {
        return "{\"title\":\"test finding\",\"type\":\"ACCESS_CONTROL\","
                + "\"severity\":\"HIGH\",\"file\":\"A.java\",\"line\":" + line
                + ",\"methodName\":\"run\",\"description\":\"scope check missing\","
                + "\"recommendation\":\"check scope\",\"ruleCode\":\"AUTHZ_TEST\","
                + "\"proofStatus\":\"CANDIDATE\",\"confidence\":0.7,"
                + "\"evidence\":[{\"file\":\"A.java\",\"line\":" + line
                + ",\"description\":\"source evidence\"}],\"httpRequests\":[]}";
    }

    private static void closePasses(PiAgentTools tools, String find, String read, String grep) {
        String findReceipt = receipt(find);
        String readReceipt = read == null ? null : receipt(read);
        String grepReceipt = grep == null ? null : receipt(grep);
        for (String pass : PASSES) {
            String ids = "inventory".equals(pass) ? "[\"" + findReceipt + "\"]"
                    : "independent-review".equals(pass)
                    ? "[\"" + readReceipt + "\",\"" + grepReceipt + "\"]"
                    : "[\"" + readReceipt + "\",\"" + grepReceipt + "\"]";
            String accepted = tools.execute(PiAgentTools.AUDIT_PASS,
                    "{\"passId\":\"" + pass + "\",\"receiptIds\":" + ids
                            + ",\"note\":\"test receipt\",\"scope\":"
                            + scopeFor(pass) + "}");
            assertTrue(accepted.startsWith("accepted audit pass"), accepted);
        }
    }

    private static void closePassesWithoutScope(PiAgentTools tools, String find, String read, String grep) {
        String findReceipt = receipt(find);
        String readReceipt = receipt(read);
        String grepReceipt = receipt(grep);
        for (String pass : PASSES) {
            String ids = "inventory".equals(pass) ? "[\"" + findReceipt + "\"]"
                    : "[\"" + readReceipt + "\",\"" + grepReceipt + "\"]";
            String accepted = tools.execute(PiAgentTools.AUDIT_PASS,
                    "{\"passId\":\"" + pass + "\",\"receiptIds\":" + ids
                            + ",\"note\":\"test receipt\"}");
            assertTrue(accepted.startsWith("accepted audit pass"), accepted);
        }
    }

    private static void closePassesWithRows(PiAgentTools tools, String find, String read, String grep) {
        String findReceipt = receipt(find);
        String readReceipt = receipt(read);
        String grepReceipt = receipt(grep);
        for (String pass : PASSES) {
            String ids = "inventory".equals(pass) ? "[\"" + findReceipt + "\"]"
                    : "[\"" + readReceipt + "\",\"" + grepReceipt + "\"]";
            String accepted = tools.execute(PiAgentTools.AUDIT_PASS,
                    "{\"passId\":\"" + pass + "\",\"receiptIds\":" + ids
                            + ",\"note\":\"test receipt\",\"scope\":"
                            + scopeWithRowsFor(pass) + "}");
            assertTrue(accepted.startsWith("accepted audit pass"), accepted);
        }
    }

    private static String scopeWithRowsFor(String pass) {
        String row = "{\"id\":\"unit-1\",\"path\":\"A.java\",\"line\":1}";
        if ("entrypoints-authz".equals(pass)) {
            return "{\"dimensions\":[\"entries\"],\"entries\":[" + row + "]}";
        }
        if ("injections-dataflow".equals(pass)) {
            return "{\"dimensions\":[\"sinks\"],\"sinks\":[" + row + "]}";
        }
        if ("business-state".equals(pass)) {
            return "{\"dimensions\":[\"branches\"],\"branches\":[" + row + "]}";
        }
        if ("sinks-callers".equals(pass)) {
            return "{\"dimensions\":[\"sinks\",\"callers\"],\"sinks\":[" + row
                    + "],\"callers\":[" + row + "]}";
        }
        if ("independent-review".equals(pass)) {
            return "{\"dimensions\":[\"entries\",\"branches\",\"sinks\",\"callers\"],"
                    + "\"entries\":[" + row + "],\"branches\":[" + row + "],\"sinks\":[" + row
                    + "],\"callers\":[" + row + "]}";
        }
        return "{\"dimensions\":[]}";
    }

    private static String scopeFor(String pass) {
        if ("entrypoints-authz".equals(pass)) {
            return "{\"dimensions\":[\"entries\"],\"entries\":[]}";
        }
        if ("injections-dataflow".equals(pass)) {
            return "{\"dimensions\":[\"sinks\"],\"sinks\":[]}";
        }
        if ("business-state".equals(pass)) {
            return "{\"dimensions\":[\"branches\"],\"branches\":[]}";
        }
        if ("sinks-callers".equals(pass)) {
            return "{\"dimensions\":[\"sinks\",\"callers\"],\"sinks\":[],\"callers\":[]}";
        }
        if ("independent-review".equals(pass)) {
            return "{\"dimensions\":[\"entries\",\"branches\",\"sinks\",\"callers\"],"
                    + "\"entries\":[],\"branches\":[],\"sinks\":[],\"callers\":[]}";
        }
        return "{\"dimensions\":[]}";
    }

    private static String receipt(String output) {
        Matcher matcher = Pattern.compile("receiptId=([a-z]+-[0-9]+)").matcher(output);
        assertTrue(matcher.find(), output);
        return matcher.group(1);
    }

    private static String completeSummary() {
        return "{\"status\":\"COMPLETE\",\"inventory\":{"
                + "\"filesDiscovered\":1,\"filesReviewed\":1,\"filesPartial\":0,"
                + "\"filesSkipped\":0,\"filesUnread\":0,\"artifactsDiscovered\":1,\"services\":1},"
                + "\"coverage\":{\"entriesDiscovered\":0,\"entriesReviewed\":0,\"callablesReviewed\":0,"
                + "\"branchesDiscovered\":0,\"branchesReviewed\":0,\"sinksDiscovered\":0,"
                + "\"sinksReviewed\":0,\"callersReconciled\":0},\"unresolved\":[],"
                + "\"exclusions\":[],\"limitations\":[],\"reviewPasses\":["
                + "\"inventory\",\"entrypoints-authz\",\"injections-dataflow\",\"files-boundaries\","
                + "\"business-state\",\"configuration-deployment\",\"sinks-callers\",\"independent-review\"]}";
    }
}
