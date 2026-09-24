package com.codeaudit.code_audit_backend.analysis.aimem;

import com.codeaudit.code_audit_backend.audit.ai.agentloop.PiAgentLoop;
import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmToolCall;
import com.codeaudit.code_audit_backend.scan.ScanProgressReporter;
import com.codeaudit.code_audit_backend.scan.ScanStage;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PiAgentLoopTest {

    @TempDir
    Path tempDir;

    @Test
    void catalogExposesSkillXmlWithoutFullPlaybook() throws Exception {
        PiSkillCatalog catalog = PiSkillCatalog.load(null);
        String xml = catalog.toXml();
        assertTrue(xml.contains("<name>security-audit</name>"));
        assertTrue(xml.contains("/skills/security-audit/SKILL.md"));
        assertTrue(!xml.contains("ctf-audit-memory"));
        assertTrue(xml.contains("<name>audit-playbook</name>"));
        String skill = catalog.readVirtual("/skills/security-audit/SKILL.md");
        assertTrue(skill.contains("submit_findings"));
        String playbook = catalog.readVirtual("/skills/audit-playbook/references/playbook.md");
        assertTrue(playbook.length() > 1000);
        assertTrue(playbook.length() > skill.length());
        assertTrue(catalog.readVirtual("/skills/language-profiles/references/java.md")
                .contains("ProcessBuilder"));
        assertTrue(catalog.readVirtual("/skills/language-profiles/references/php.md")
                .contains("unserialize"));
        assertTrue(catalog.readVirtual("/skills/language-profiles/references/csharp.md")
                .contains("Process.Start"));
        assertTrue(catalog.skills().stream().anyMatch(item -> "security-audit".equals(item.name())));
        assertTrue(catalog.skills().get(0).description().length() > 10);

        Path contractFile = tempDir.resolve("contract.war");
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(contractFile))) {
            zip.putNextEntry(new ZipEntry("src/App.java"));
            zip.write("class App {}".getBytes(StandardCharsets.UTF_8));
            zip.closeEntry();
        }
        PiAgentTools reader = new PiAgentTools(contractFile, catalog, 400, 10);
        String loadedSkill = reader.execute(PiAgentTools.READ,
                "{\"path\":\"/skills/security-audit/SKILL.md\"}");
        String loadedPlaybook = reader.execute(PiAgentTools.READ,
                "{\"path\":\"/skills/audit-playbook/references/playbook.md\"}");
        assertTrue(loadedSkill.contains("最小合法示例"));
        assertTrue(loadedPlaybook.contains("AICodeaudit `submit_findings` adapter contract"));
    }

    @Test
    void submitToolAdvertisesWebFindingContract() {
        com.alibaba.fastjson2.JSONArray definitions = PiAgentTools.definitions();
        com.alibaba.fastjson2.JSONObject submit = null;
        for (int i = 0; i < definitions.size(); i++) {
            com.alibaba.fastjson2.JSONObject candidate = definitions.getJSONObject(i);
            if (PiAgentTools.SUBMIT.equals(candidate.getJSONObject("function").getString("name"))) {
                submit = candidate;
                break;
            }
        }
        assertTrue(submit != null);
        com.alibaba.fastjson2.JSONObject params = submit.getJSONObject("function").getJSONObject("parameters");
        assertEquals(Boolean.FALSE, params.getBoolean("additionalProperties"));
        com.alibaba.fastjson2.JSONObject findingItems = params.getJSONObject("properties")
                .getJSONObject("findings").getJSONObject("items");
        com.alibaba.fastjson2.JSONArray required = findingItems.getJSONArray("required");
        assertTrue(required.contains("title"));
        assertTrue(required.contains("description"));
        assertTrue(required.contains("confidence"));
        assertTrue(required.contains("httpRequests"));
        assertEquals("array", findingItems.getJSONObject("properties")
                .getJSONObject("httpRequests").getString("type"));
        assertTrue(findingItems.getJSONObject("properties")
                .getJSONObject("httpRequests").getJSONObject("items")
                .getJSONObject("properties").getJSONObject("verified").getJSONArray("enum")
                .contains(Boolean.FALSE));
        assertTrue(params.getJSONObject("properties").containsKey("auditSummary"));
    }

    @Test
    void auditPassToolAdvertisesSemanticScopeContract() {
        com.alibaba.fastjson2.JSONArray definitions = PiAgentTools.definitions();
        com.alibaba.fastjson2.JSONObject auditPass = null;
        for (int i = 0; i < definitions.size(); i++) {
            com.alibaba.fastjson2.JSONObject candidate = definitions.getJSONObject(i);
            if (PiAgentTools.AUDIT_PASS.equals(candidate.getJSONObject("function").getString("name"))) {
                auditPass = candidate;
                break;
            }
        }
        assertTrue(auditPass != null);
        com.alibaba.fastjson2.JSONObject params = auditPass.getJSONObject("function").getJSONObject("parameters");
        com.alibaba.fastjson2.JSONObject scope = params.getJSONObject("properties").getJSONObject("scope");
        assertTrue(scope != null);
        assertTrue(scope.getJSONArray("required").contains("dimensions"));
        assertTrue(scope.getJSONObject("properties").getJSONObject("dimensions")
                .getJSONObject("items").getJSONArray("enum").contains("sinks"));
        assertTrue(scope.getJSONObject("properties").containsKey("entries"));
    }

    @Test
    void submitToolRejectsEnvelopeFieldsOutsideFindings() throws Exception {
        Path contractFile = tempDir.resolve("contract-extra.war");
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(contractFile))) {
            zip.putNextEntry(new ZipEntry("src/App.java"));
            zip.write("class App {}".getBytes(StandardCharsets.UTF_8));
            zip.closeEntry();
        }
        PiAgentTools tools = new PiAgentTools(contractFile, PiSkillCatalog.load(null), 2000, 10);
        String result = tools.execute(PiAgentTools.SUBMIT,
                "{\"findings\":[],\"schemaVersion\":\"finding/v1\"}");
        assertTrue(result.startsWith("error:"));
        assertTrue(!tools.submitted());
    }

    @Test
    void toolsReadTargetAndSubmitFindings() throws Exception {
        Path war = tempDir.resolve("app.war");
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(war))) {
            zip.putNextEntry(new ZipEntry("WEB-INF/web.xml"));
            zip.write("<web-app/>".getBytes(StandardCharsets.UTF_8));
            zip.closeEntry();
        }
        PiSkillCatalog catalog = PiSkillCatalog.load(null);
        PiAgentTools tools = new PiAgentTools(war, catalog, 2000, 10);
        String listed = tools.execute(PiAgentTools.FIND, "{\"path\":\"/target\"}");
        assertTrue(listed.contains("/target/WEB-INF/web.xml"), listed);
        String xml = tools.execute(PiAgentTools.READ, "{\"path\":\"/target/WEB-INF/web.xml\"}");
        assertTrue(xml.contains("web-app"));
        tools.setFinalTurn(true);
        tools.execute(PiAgentTools.SUBMIT,
                "{\"findings\":[{\"title\":\"missing auth\",\"type\":\"ACCESS_CONTROL\","
                        + "\"severity\":\"HIGH\",\"file\":\"WEB-INF/web.xml\",\"line\":0,"
                        + "\"methodName\":\"\",\"description\":\"missing authorization\","
                        + "\"recommendation\":\"add authorization\",\"ruleCode\":\"AUTHZ_MISSING\","
                        + "\"proofStatus\":\"CANDIDATE\",\"confidence\":0.5,\"evidence\":[{\"description\":\"未校验对象归属\"}],"
                        + "\"httpRequests\":[]}],\"auditSummary\":" + partialSummary() + "}");
        assertTrue(tools.submitted());
        assertEquals(1, tools.findings().size());
        assertEquals("ACCESS_CONTROL", tools.findings().get(0).getType());
        assertTrue(tools.auditSummary() != null);
        assertEquals("PARTIAL", tools.auditSummary().get("status"));
    }

    @Test
    void findAndReadExposeCursorsInsteadOfSilentlyTruncating() throws Exception {
        Path root = tempDir.resolve("large-artifact");
        Files.createDirectories(root);
        Files.write(root.resolve("a.java"), "class A {}\n".getBytes(StandardCharsets.UTF_8));
        Files.write(root.resolve("b.java"), "class B {}\n".getBytes(StandardCharsets.UTF_8));
        Files.write(root.resolve("c.java"), "class C {}\n".getBytes(StandardCharsets.UTF_8));
        StringBuilder longFile = new StringBuilder();
        for (int i = 1; i <= 5; i++) {
            longFile.append("line-").append(i).append('\n');
        }
        Files.write(root.resolve("Long.java"), longFile.toString().getBytes(StandardCharsets.UTF_8));
        PiAgentTools tools = new PiAgentTools(root, PiSkillCatalog.load(null), 400, 10);

        String first = tools.execute(PiAgentTools.FIND, "{\"path\":\"/target\",\"glob\":\"*.java\",\"limit\":1}");
        assertTrue(first.contains("total=4"), first);
        assertTrue(first.contains("nextOffset=1"), first);
        String second = tools.execute(PiAgentTools.FIND,
                "{\"path\":\"/target\",\"glob\":\"*.java\",\"offset\":1,\"limit\":10}");
        assertTrue(second.contains("/target/b.java") || second.contains("/target/Long.java"), second);

        String chunk = tools.execute(PiAgentTools.READ,
                "{\"path\":\"/target/Long.java\",\"startLine\":1,\"maxLines\":2}");
        assertTrue(chunk.contains("truncated=true"), chunk);
        assertTrue(chunk.contains("NEXT startLine=3"), chunk);
    }

    @Test
    void searchCursorAdvancesOnlyPastRowsActuallyDeliveredWhenOutputWouldBeClipped() throws Exception {
        Path root = tempDir.resolve("large-search-output");
        Files.createDirectories(root);
        for (int i = 0; i < 700; i++) {
            String name = String.format("f%04d_%s.java", Integer.valueOf(i),
                    "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx");
            Files.write(root.resolve(name), ("class F" + i + " {}\n").getBytes(StandardCharsets.UTF_8));
        }
        StringBuilder matches = new StringBuilder();
        for (int i = 0; i < 700; i++) {
            matches.append("MATCH_").append(String.format("%04d", Integer.valueOf(i)))
                    .append('_').append("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")
                    .append('\n');
        }
        Files.write(root.resolve("matches.txt"), matches.toString().getBytes(StandardCharsets.UTF_8));

        PiAgentTools tools = new PiAgentTools(root, PiSkillCatalog.load(null), 2000, 10);
        String firstFind = tools.execute(PiAgentTools.FIND,
                "{\"path\":\"/target\",\"limit\":500}");
        assertTrue(firstFind.length() < 12000, "find page must fit the agent message clip");
        int findNext = nextOffset(firstFind);
        assertTrue(findNext > 0 && findNext < 500, firstFind.substring(0, Math.min(300, firstFind.length())));
        String secondFind = tools.execute(PiAgentTools.FIND,
                "{\"path\":\"/target\",\"offset\":" + findNext + ",\"limit\":500}");
        assertTrue(secondFind.contains("/target/f" + String.format("%04d", Integer.valueOf(findNext)) + "_"),
                secondFind.substring(0, Math.min(400, secondFind.length())));

        String firstGrep = tools.execute(PiAgentTools.GREP,
                "{\"pattern\":\"MATCH_\",\"path\":\"/target\",\"limit\":200}");
        assertTrue(firstGrep.length() < 12000, "grep page must fit the agent message clip");
        int grepNext = nextOffset(firstGrep);
        assertTrue(grepNext > 0 && grepNext < 200, firstGrep.substring(0, Math.min(300, firstGrep.length())));
        String secondGrep = tools.execute(PiAgentTools.GREP,
                "{\"pattern\":\"MATCH_\",\"path\":\"/target\",\"offset\":" + grepNext + ",\"limit\":200}");
        assertTrue(secondGrep.contains("MATCH_" + String.format("%04d", Integer.valueOf(grepNext))),
                secondGrep.substring(0, Math.min(400, secondGrep.length())));
    }

    @Test
    void pathologicalArchivePathAdvancesCursorAndMarksCoverageDebt() throws Exception {
        Path archive = tempDir.resolve("long-path.zip");
        StringBuilder name = new StringBuilder("dir/");
        while (name.length() < 12000) {
            name.append('x');
        }
        name.append(".java");
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(archive))) {
            zip.putNextEntry(new ZipEntry(name.toString()));
            zip.write("class VeryLongPath {}\n".getBytes(StandardCharsets.UTF_8));
            zip.closeEntry();
            zip.putNextEntry(new ZipEntry("z.java"));
            zip.write("class Z {}\n".getBytes(StandardCharsets.UTF_8));
            zip.closeEntry();
        }
        PiAgentTools tools = new PiAgentTools(archive, PiSkillCatalog.load(null), 2000, 10);
        String listed = tools.execute(PiAgentTools.FIND,
                "{\"path\":\"/target\",\"limit\":1}");
        assertTrue(listed.length() <= 10000, "search result must stay below tool clip");
        assertTrue(listed.contains("rowTruncated=true"), listed.substring(0, Math.min(240, listed.length())));
        int next = nextOffset(listed);
        assertEquals(1, next, "the cursor must advance beyond the unrenderable row");
    }

    @Test
    void emptyReviewableFileCanBeClosedAsRead() throws Exception {
        Path root = tempDir.resolve("empty-file");
        Files.createDirectories(root);
        Files.write(root.resolve("Empty.java"), new byte[0]);
        PiAgentTools tools = new PiAgentTools(root, PiSkillCatalog.load(null), 400, 10);
        tools.execute(PiAgentTools.FIND, "{\"path\":\"/target\"}");
        String output = tools.execute(PiAgentTools.READ, "{\"path\":\"/target/Empty.java\"}");
        assertTrue(output.contains("lines=1-1"), output);
        assertTrue(!output.contains("truncated=true"), output);
    }

    private static int nextOffset(String output) {
        int marker = output.indexOf("nextOffset=");
        assertTrue(marker >= 0, output.substring(0, Math.min(300, output.length())));
        int start = marker + "nextOffset=".length();
        int end = start;
        while (end < output.length() && Character.isDigit(output.charAt(end))) {
            end++;
        }
        return Integer.parseInt(output.substring(start, end));
    }

    @Test
    void completeSubmissionIsDowngradedWhenOnlyFilteredInventoryWasRead() throws Exception {
        Path root = tempDir.resolve("filtered-inventory");
        Files.createDirectories(root);
        Files.write(root.resolve("A.java"), "class A {}\n".getBytes(StandardCharsets.UTF_8));
        Files.write(root.resolve("application.yml"), "debug: true\n".getBytes(StandardCharsets.UTF_8));
        PiAgentTools tools = new PiAgentTools(root, PiSkillCatalog.load(null), 2000, 10);

        tools.execute(PiAgentTools.FIND, "{\"path\":\"/target\",\"glob\":\"*.java\"}");
        tools.execute(PiAgentTools.READ, "{\"path\":\"/target/A.java\"}");
        tools.setFinalTurn(true);
        String result = tools.execute(PiAgentTools.SUBMIT,
                "{\"findings\":[],\"auditSummary\":" + completeSummary(1, 1, 0) + "}");

        assertTrue(result.startsWith("accepted"), result);
        assertEquals("PARTIAL", tools.auditSummary().get("status"));
        assertTrue(!((List<?>) tools.auditSummary().get("unresolved")).isEmpty());
    }

    @Test
    void runtimeInventoryOverridesInventedSmallerCounts() throws Exception {
        Path root = tempDir.resolve("runtime-counts");
        Files.createDirectories(root);
        Files.write(root.resolve("A.java"), "class A {}\n".getBytes(StandardCharsets.UTF_8));
        Files.write(root.resolve("B.java"), "class B {}\n".getBytes(StandardCharsets.UTF_8));
        PiAgentTools tools = new PiAgentTools(root, PiSkillCatalog.load(null), 2000, 10);

        tools.execute(PiAgentTools.FIND, "{\"path\":\"/target\"}");
        tools.execute(PiAgentTools.READ, "{\"path\":\"/target/A.java\"}");
        tools.setFinalTurn(true);
        String result = tools.execute(PiAgentTools.SUBMIT,
                "{\"findings\":[],\"auditSummary\":" + completeSummary(1, 1, 0) + "}");

        assertTrue(result.startsWith("accepted"), result);
        java.util.Map<?, ?> inventory = (java.util.Map<?, ?>) tools.auditSummary().get("inventory");
        assertEquals(2, ((Number) inventory.get("filesDiscovered")).intValue());
        assertEquals(1, ((Number) inventory.get("filesUnread")).intValue());
        assertEquals("PARTIAL", tools.auditSummary().get("status"));
    }

    @Test
    void pagedReadsMustCoverEveryLineBeforeCompleteIsAccepted() throws Exception {
        Path root = tempDir.resolve("paged-read-coverage");
        Files.createDirectories(root);
        Files.write(root.resolve("Long.java"),
                "one\ntwo\nthree\nfour\nfive\n".getBytes(StandardCharsets.UTF_8));
        PiAgentTools complete = new PiAgentTools(root, PiSkillCatalog.load(null), 400, 10);
        String completeFind = complete.execute(PiAgentTools.FIND, "{\"path\":\"/target\"}");
        complete.execute(PiAgentTools.READ,
                "{\"path\":\"/target/Long.java\",\"startLine\":1,\"maxLines\":2}");
        complete.execute(PiAgentTools.READ,
                "{\"path\":\"/target/Long.java\",\"startLine\":3,\"maxLines\":2}");
        String completeRead = complete.execute(PiAgentTools.READ,
                "{\"path\":\"/target/Long.java\",\"startLine\":5,\"maxLines\":10}");
        closeAllPasses(complete, completeFind, completeRead, "class", "/target");
        complete.setFinalTurn(true);
        String accepted = complete.execute(PiAgentTools.SUBMIT,
                "{\"findings\":[],\"auditSummary\":" + completeSummary(1, 1, 0) + "}");
        assertTrue(accepted.startsWith("accepted"), accepted);
        assertEquals("COMPLETE", complete.auditSummary().get("status"));

        PiAgentTools gap = new PiAgentTools(root, PiSkillCatalog.load(null), 400, 10);
        gap.execute(PiAgentTools.FIND, "{\"path\":\"/target\"}");
        gap.execute(PiAgentTools.READ,
                "{\"path\":\"/target/Long.java\",\"startLine\":3,\"maxLines\":10}");
        gap.setFinalTurn(true);
        String downgraded = gap.execute(PiAgentTools.SUBMIT,
                "{\"findings\":[],\"auditSummary\":" + completeSummary(1, 1, 0) + "}");
        assertTrue(downgraded.startsWith("accepted"), downgraded);
        assertEquals("PARTIAL", gap.auditSummary().get("status"));
    }

    @Test
    void completeSummaryRejectsUnexplainedSkippedFiles() {
        String error = AuditSummaryValidator.validate(
                com.alibaba.fastjson2.JSON.parseObject(completeSummary(2, 1, 1)));
        assertTrue(error != null && error.contains("exclusions"), String.valueOf(error));
    }

    @Test
    void nonFinalCompleteSubmissionReturnsCoverageDebtInsteadOfEnding() throws Exception {
        Path root = tempDir.resolve("continue-coverage");
        Files.createDirectories(root);
        Files.write(root.resolve("A.java"), "class A {}\n".getBytes(StandardCharsets.UTF_8));
        PiAgentTools tools = new PiAgentTools(root, PiSkillCatalog.load(null), 2000, 10);

        String result = tools.execute(PiAgentTools.SUBMIT,
                "{\"findings\":[],\"auditSummary\":" + completeSummary(1, 1, 0) + "}");

        assertTrue(result.startsWith("error: coverage is not complete"), result);
        assertTrue(!tools.submitted());
    }

    @Test
    void emptyPartialWithoutCoverageDebtCannotEndBeforeFinalTurn() throws Exception {
        Path root = tempDir.resolve("premature-partial");
        Files.createDirectories(root);
        Files.write(root.resolve("A.java"), "class A {}\n".getBytes(StandardCharsets.UTF_8));
        PiAgentTools tools = new PiAgentTools(root, PiSkillCatalog.load(null), 2000, 10);

        tools.setFinalTurn(false);
        String first = tools.execute(PiAgentTools.SUBMIT,
                "{\"findings\":[],\"auditSummary\":" + emptyPartialSummary() + "}");
        assertTrue(first.startsWith("error: coverage is not complete"), first);
        assertTrue(!tools.submitted());

        tools.setFinalTurn(true);
        String finalResult = tools.execute(PiAgentTools.SUBMIT,
                "{\"findings\":[],\"auditSummary\":" + emptyPartialSummary() + "}");
        assertTrue(finalResult.startsWith("accepted"), finalResult);
        assertTrue(!((List<?>) tools.auditSummary().get("unresolved")).isEmpty());
    }

    @Test
    void anyPartialCheckpointWithFindingsOrDebtMustContinueBeforeFinalTurn() throws Exception {
        Path root = tempDir.resolve("debt-partial");
        Files.createDirectories(root);
        Files.write(root.resolve("A.java"), "class A {}\n".getBytes(StandardCharsets.UTF_8));
        PiAgentTools tools = new PiAgentTools(root, PiSkillCatalog.load(null), 2000, 10);

        tools.setFinalTurn(false);
        String first = tools.execute(PiAgentTools.SUBMIT,
                "{\"findings\":[],\"auditSummary\":" + partialSummary() + "}");
        assertTrue(first.startsWith("error: coverage is not complete"), first);
        assertTrue(!tools.submitted());

        // The model may discover no finding in the first pass, but the
        // unresolved row still means sibling files/branches have not been
        // audited.  It must not terminate the scan early.
        tools.setFinalTurn(true);
        String finalResult = tools.execute(PiAgentTools.SUBMIT,
                "{\"findings\":[],\"auditSummary\":" + partialSummary() + "}");
        assertTrue(finalResult.startsWith("accepted"), finalResult);
    }

    @Test
    void longSingleLineSourceCanBePagedWithoutPermanentCoverageDebt() throws Exception {
        Path root = tempDir.resolve("long-single-line");
        Files.createDirectories(root);
        StringBuilder source = new StringBuilder();
        for (int i = 0; i < 1200; i++) {
            source.append((char) ('a' + (i % 26)));
        }
        Files.write(root.resolve("Generated.js"), source.toString().getBytes(StandardCharsets.UTF_8));
        PiAgentTools tools = new PiAgentTools(root, PiSkillCatalog.load(null), 400, 10);
        tools.execute(PiAgentTools.FIND, "{\"path\":\"/target\"}");

        String first = tools.execute(PiAgentTools.READ,
                "{\"path\":\"/target/Generated.js\",\"limit\":400}");
        assertTrue(first.contains("NEXT offset=400"), first);
        assertTrue(!first.contains("UNRESOLVED"), first);
        String second = tools.execute(PiAgentTools.READ,
                "{\"path\":\"/target/Generated.js\",\"offset\":400,\"limit\":400}");
        assertTrue(second.contains("NEXT offset=800"), second);
        String finalChunk = tools.execute(PiAgentTools.READ,
                "{\"path\":\"/target/Generated.js\",\"offset\":800,\"limit\":400}");

        closeAllPasses(tools, tools.execute(PiAgentTools.FIND, "{\"path\":\"/target\"}"),
                finalChunk, "[a-z]", "/target");
        tools.setFinalTurn(true);
        String accepted = tools.execute(PiAgentTools.SUBMIT,
                "{\"findings\":[],\"auditSummary\":" + completeSummary(1, 1, 0) + "}");
        assertTrue(accepted.startsWith("accepted"), accepted);
        assertEquals("COMPLETE", tools.auditSummary().get("status"));
    }

    @Test
    void filteredFindDescendsIntoArchivesBeforeApplyingGlob() throws Exception {
        Path root = tempDir.resolve("nested-archive-filter");
        Files.createDirectories(root);
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(root.resolve("lib.jar")))) {
            zip.putNextEntry(new ZipEntry("hidden/Hidden.java"));
            zip.write("class Hidden {}\n".getBytes(StandardCharsets.UTF_8));
            zip.closeEntry();
        }
        PiAgentTools tools = new PiAgentTools(root, PiSkillCatalog.load(null), 2000, 10);
        String listed = tools.execute(PiAgentTools.FIND,
                "{\"path\":\"/target\",\"glob\":\"*.java\"}");
        assertTrue(listed.contains("/target/lib.jar!/hidden/Hidden.java"), listed);
    }

    @Test
    void checkpointMergeKeepsDistinctFindingsAtTheSameMethod() throws Exception {
        Path root = tempDir.resolve("checkpoint-distinct-findings");
        Files.createDirectories(root);
        Files.write(root.resolve("A.java"), "class A { void run(String x) {} }\n"
                .getBytes(StandardCharsets.UTF_8));
        PiAgentTools tools = new PiAgentTools(root, PiSkillCatalog.load(null), 2000, 10);
        tools.execute(PiAgentTools.FIND, "{\"path\":\"/target\"}");
        tools.execute(PiAgentTools.READ, "{\"path\":\"/target/A.java\"}");

        String first = findingJson("SQL_INJECTION", "SQLI_CONCAT", "x reaches a SQL sink");
        String second = findingJson("COMMAND_INJECTION", "CMDI_CONCAT", "x reaches a process sink");
        tools.setFinalTurn(false);
        String checkpoint = tools.execute(PiAgentTools.SUBMIT,
                "{\"findings\":[" + first + "],\"auditSummary\":" + partialSummary() + "}");
        assertTrue(checkpoint.startsWith("error: coverage is not complete"), checkpoint);
        assertTrue(!tools.submitted());

        tools.setFinalTurn(true);
        String accepted = tools.execute(PiAgentTools.SUBMIT,
                "{\"findings\":[" + second + "],\"auditSummary\":" + partialSummary() + "}");
        assertTrue(accepted.startsWith("accepted"), accepted);
        assertEquals(2, tools.findings().size(), "independent sink claims must survive checkpoint merging");
    }

    private static String findingJson(String type, String ruleCode, String description) {
        return "{\"title\":\"" + type + "\",\"type\":\"" + type
                + "\",\"severity\":\"HIGH\",\"file\":\"A.java\",\"line\":1,"
                + "\"methodName\":\"run\",\"description\":\"" + description
                + "\",\"recommendation\":\"validate input\",\"ruleCode\":\"" + ruleCode
                + "\",\"proofStatus\":\"CANDIDATE\",\"confidence\":0.6,"
                + "\"evidence\":[{\"role\":\"sink\",\"file\":\"A.java\","
                + "\"line\":1,\"methodName\":\"run\",\"description\":\"" + description
                + "\"}],\"httpRequests\":[]}";
    }

    @Test
    void loopLoadsSkillThenSubmits() throws Exception {
        Path war = tempDir.resolve("app.war");
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(war))) {
            zip.putNextEntry(new ZipEntry("WEB-INF/web.xml"));
            zip.write("<web-app/>".getBytes(StandardCharsets.UTF_8));
            zip.closeEntry();
        }
        PiSkillCatalog catalog = PiSkillCatalog.load(null);
        PiAgentTools tools = new PiAgentTools(war, catalog, 2000, 10);
        PiAgentLoop loop = new PiAgentLoop(new PiAgentLoop.TurnRunner() {
            private int turn;

            @Override
            public AuditLlmResult complete(List<AuditLlmMessage> messages, com.alibaba.fastjson2.JSONArray toolDefs) {
                turn++;
                AuditLlmResult result = new AuditLlmResult();
                if (turn == 1) {
                    result.setToolCalls(Collections.singletonList(
                            new AuditLlmToolCall("c1", "read", "{\"path\":\"/skills/security-audit/SKILL.md\"}")));
                    return result;
                }
                result.setToolCalls(Collections.singletonList(
                        new AuditLlmToolCall("c2", "submit_findings",
                                "{\"findings\":[{\"title\":\"idor\",\"type\":\"IDOR\",\"severity\":\"HIGH\","
                                        + "\"file\":\"ActController.class\",\"line\":1,\"methodName\":\"get\","
                                        + "\"description\":\"object scope missing\",\"recommendation\":\"check owner\","
                                        + "\"ruleCode\":\"AUTHZ_SCOPE\",\"proofStatus\":\"CANDIDATE\","
                                        + "\"confidence\":0.6,\"evidence\":[{\"description\":\"对象 id 未校验\"}],\"httpRequests\":[]}],"
                                        + "\"auditSummary\":" + partialSummary() + "}") ));
                return result;
            }
        }, 6);
        AnalysisRequest request = AnalysisRequest.builder()
                .analysisRunId("t1")
                .projectId(1L)
                .language("java")
                .artifactPath(war.toString())
                .build();
        final List<ScanStage> stages = new java.util.ArrayList<ScanStage>();
        ScanProgressReporter reporter = new ScanProgressReporter() {
            @Override
            public void update(int progressPercent, ScanStage stage, String detailMessage) {
                stages.add(stage);
            }

            @Override
            public void checkCancelled() {
            }
        };
        List<UnifiedFinding> findings = loop.run(request, catalog, tools, reporter);
        assertEquals(1, findings.size());
        assertEquals("IDOR", findings.get(0).getType());
        assertTrue(tools.submitted());
        assertTrue(stages.contains(ScanStage.AI_AUDIT));
        assertTrue(!stages.contains(ScanStage.SAST_SCAN));
    }

    @Test
    void skillReferenceTailIsNotClippedToSourceToolLimit() throws Exception {
        Path root = tempDir.resolve("skill-tail");
        Files.createDirectories(root);
        Files.write(root.resolve("A.java"), "class A {}\n".getBytes(StandardCharsets.UTF_8));
        PiSkillCatalog catalog = PiSkillCatalog.load(null);
        PiAgentTools tools = new PiAgentTools(root, catalog, 2000, 10);
        final String[] capturedToolOutput = {null};
        PiAgentLoop loop = new PiAgentLoop(new PiAgentLoop.TurnRunner() {
            private int turn;

            @Override
            public AuditLlmResult complete(List<AuditLlmMessage> messages,
                                           com.alibaba.fastjson2.JSONArray toolDefs) {
                turn++;
                if (turn == 1) {
                    AuditLlmResult result = new AuditLlmResult();
                    result.setToolCalls(Collections.singletonList(new AuditLlmToolCall(
                            "playbook", "read",
                            "{\"path\":\"/skills/audit-playbook/references/playbook.md\"}")));
                    return result;
                }
                for (AuditLlmMessage message : messages) {
                    if (AuditLlmMessage.ROLE_TOOL.equals(message.getRole())
                            && message.getContent() != null) {
                        capturedToolOutput[0] = message.getContent();
                    }
                }
                AuditLlmResult result = new AuditLlmResult();
                result.setToolCalls(Collections.singletonList(new AuditLlmToolCall(
                        "submit", "submit_findings",
                        "{\"findings\":[],\"auditSummary\":" + partialSummary() + "}")));
                return result;
            }
        }, 2);
        loop.run(AnalysisRequest.builder().analysisRunId("skill-tail").projectId(1L)
                .language("java").artifactPath(root.toString()).build(), catalog, tools, null);

        String expected = catalog.readVirtual("/skills/audit-playbook/references/playbook.md");
        assertTrue(capturedToolOutput[0] != null);
        assertTrue(capturedToolOutput[0].length() > 12000,
                "reference output should not use the source/search clip limit");
        String tail = expected.substring(Math.max(0, expected.length() - 400));
        assertTrue(capturedToolOutput[0].contains(tail),
                "the end of the playbook contains mandatory persistence/coverage rules");
    }

    @Test
    void executesTrailingParallelReadsBeforeAcceptingSubmit() throws Exception {
        Path root = tempDir.resolve("parallel-submit");
        Files.createDirectories(root);
        Files.write(root.resolve("A.java"), "class A {}\n".getBytes(StandardCharsets.UTF_8));
        PiSkillCatalog catalog = PiSkillCatalog.load(null);
        PiAgentTools tools = new PiAgentTools(root, catalog, 2000, 10);
        final int[] turns = {0};
        PiAgentLoop loop = new PiAgentLoop(new PiAgentLoop.TurnRunner() {
            @Override
            public AuditLlmResult complete(List<AuditLlmMessage> messages,
                                           com.alibaba.fastjson2.JSONArray toolDefs) {
                turns[0]++;
                AuditLlmResult result = new AuditLlmResult();
                String submit = "{\"findings\":[],\"auditSummary\":"
                        + completeSummary(1, 1, 0) + "}";
                if (turns[0] == 1) {
                    result.setToolCalls(java.util.Arrays.asList(
                            new AuditLlmToolCall("find", "find", "{\"path\":\"/target\"}"),
                            new AuditLlmToolCall("read", "read", "{\"path\":\"/target/A.java\"}"),
                            new AuditLlmToolCall("submit", "submit_findings", submit),
                            // This call deliberately follows submit in the same
                            // provider batch.  It must not be dropped by the
                            // loop's terminal-submission fast path.
                            new AuditLlmToolCall("tail", "grep",
                                    "{\"pattern\":\"class\",\"path\":\"/target\"}")));
                } else {
                    result.setToolCalls(Collections.singletonList(
                            new AuditLlmToolCall("submit-final", "submit_findings", submit)));
                }
                return result;
            }
        }, 3);

        AnalysisRequest request = AnalysisRequest.builder()
                .analysisRunId("parallel-submit")
                .projectId(1L)
                .language("java")
                .artifactPath(root.toString())
                .build();
        List<UnifiedFinding> findings = loop.run(request, catalog, tools, null);

        assertEquals(3, turns[0], "trailing coverage plus receipt-gated passes require another handoff turn");
        assertTrue(tools.submitted());
        assertTrue(findings.isEmpty());
    }

    @Test
    void glmQuotaErrorIsThrownAsReadableMessage() throws Exception {
        Path war = tempDir.resolve("app.war");
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(war))) {
            zip.putNextEntry(new ZipEntry("WEB-INF/web.xml"));
            zip.write("<web-app/>".getBytes(StandardCharsets.UTF_8));
            zip.closeEntry();
        }
        PiSkillCatalog catalog = PiSkillCatalog.load(null);
        PiAgentTools tools = new PiAgentTools(war, catalog, 2000, 10);
        PiAgentLoop loop = new PiAgentLoop(new PiAgentLoop.TurnRunner() {
            @Override
            public AuditLlmResult complete(List<AuditLlmMessage> messages, com.alibaba.fastjson2.JSONArray toolDefs) {
                AuditLlmResult result = new AuditLlmResult();
                result.setError("余额不足或无可用资源包,请充值。");
                result.setErrorCode("QUOTA_EXHAUSTED");
                return result;
            }
        }, 4);
        AnalysisRequest request = AnalysisRequest.builder()
                .analysisRunId("t-err")
                .projectId(1L)
                .artifactPath(war.toString())
                .build();
        try {
            loop.run(request, catalog, tools, null);
            throw new AssertionError("expected model failure");
        } catch (IllegalStateException ex) {
            // readableModelError 对 humanize 后的「模型供应商…」文案早返回（不再叠加前缀），两种形态都合法
            assertTrue(ex.getMessage().contains("技能引擎模型调用失败")
                            || ex.getMessage().contains("模型供应商"), ex.getMessage());
            assertTrue(ex.getMessage().contains("余额不足") || ex.getMessage().contains("1113"),
                    ex.getMessage());
        }
    }

    private static String completeSummary(int discovered, int reviewed, int skipped) {
        return "{\"status\":\"COMPLETE\",\"inventory\":{"
                + "\"filesDiscovered\":" + discovered + ",\"filesReviewed\":" + reviewed + ","
                + "\"filesPartial\":0,\"filesSkipped\":" + skipped + ",\"filesUnread\":0,"
                + "\"artifactsDiscovered\":1,\"services\":1},\"coverage\":{"
                + "\"entriesDiscovered\":0,\"entriesReviewed\":0,\"callablesReviewed\":0,"
                + "\"branchesDiscovered\":0,\"branchesReviewed\":0,\"sinksDiscovered\":0,"
                + "\"sinksReviewed\":0,\"callersReconciled\":0},\"unresolved\":[],"
                + "\"exclusions\":[],\"limitations\":[],\"reviewPasses\":["
                + "\"inventory\",\"entrypoints-authz\",\"injections-dataflow\",\"files-boundaries\","
                + "\"business-state\",\"configuration-deployment\",\"sinks-callers\",\"independent-review\"]}";
    }

    private static void closeAllPasses(PiAgentTools tools, String findOutput,
                                       String readOutput, String grepPattern, String grepPath) {
        String findReceipt = receiptId(findOutput);
        String readReceipt = receiptId(readOutput);
        String grepReceipt = receiptId(tools.execute(PiAgentTools.GREP,
                "{\"pattern\":\"" + grepPattern + "\",\"path\":\"" + grepPath + "\"}"));
        String[] passes = {"inventory", "entrypoints-authz", "injections-dataflow", "files-boundaries",
                "business-state", "configuration-deployment", "sinks-callers", "independent-review"};
        for (String pass : passes) {
            String ids = "inventory".equals(pass) ? "[\"" + findReceipt + "\"]"
                    : "[\"" + readReceipt + "\",\"" + grepReceipt + "\"]";
            String result = tools.execute(PiAgentTools.AUDIT_PASS,
                    "{\"passId\":\"" + pass + "\",\"receiptIds\":" + ids
                            + ",\"note\":\"test receipt\",\"scope\":"
                            + scopeForPass(pass) + "}");
            assertTrue(result.startsWith("accepted audit pass"), result);
        }
    }

    private static String scopeForPass(String pass) {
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

    private static String receiptId(String output) {
        int marker = output.indexOf("receiptId=");
        assertTrue(marker >= 0, output);
        int start = marker + "receiptId=".length();
        int end = start;
        while (end < output.length()
                && (Character.isLetter(output.charAt(end)) || Character.isDigit(output.charAt(end))
                || output.charAt(end) == '-')) {
            end++;
        }
        return output.substring(start, end);
    }

    private static String partialSummary() {
        return "{\"status\":\"PARTIAL\",\"inventory\":{\"filesDiscovered\":0,"
                + "\"filesReviewed\":0,\"filesPartial\":0,\"filesSkipped\":0,\"filesUnread\":0,"
                + "\"artifactsDiscovered\":1,\"services\":1},\"coverage\":{\"entriesDiscovered\":0,"
                + "\"entriesReviewed\":0,\"callablesReviewed\":0,\"branchesDiscovered\":0,"
                + "\"branchesReviewed\":0,\"sinksDiscovered\":0,\"sinksReviewed\":0,"
                + "\"callersReconciled\":0},\"unresolved\":[{\"kind\":\"runtime\","
                + "\"id\":\"test\",\"reason\":\"bounded test\",\"nextAction\":\"continue\"}],"
                + "\"exclusions\":[],\"limitations\":[\"bounded test\"],\"reviewPasses\":[]}";
    }

    private static String emptyPartialSummary() {
        return "{\"status\":\"PARTIAL\",\"inventory\":{\"filesDiscovered\":0,"
                + "\"filesReviewed\":0,\"filesPartial\":0,\"filesSkipped\":0,\"filesUnread\":0,"
                + "\"artifactsDiscovered\":1,\"services\":1},\"coverage\":{\"entriesDiscovered\":0,"
                + "\"entriesReviewed\":0,\"callablesReviewed\":0,\"branchesDiscovered\":0,"
                + "\"branchesReviewed\":0,\"sinksDiscovered\":0,\"sinksReviewed\":0,"
                + "\"callersReconciled\":0},\"unresolved\":[],\"exclusions\":[],"
                + "\"limitations\":[],\"reviewPasses\":[]}";
    }
}
