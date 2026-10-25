package com.codeaudit.code_audit_backend.audit.ai.skill;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.test.util.ReflectionTestUtils;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.HashMap;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * 脚本执行器端到端（依赖 python3；环境缺失时跳过）。
 */
class SkillScriptRunnerTest {

    @TempDir
    Path tempDir;

    private SkillScriptRunner runner;
    private SkillManifest manifest;
    private static boolean pythonAvailable;

    @BeforeAll
    static void probePython() {
        try {
            Process process = new ProcessBuilder("python3", "--version").start();
            pythonAvailable = process.waitFor(10, java.util.concurrent.TimeUnit.SECONDS)
                    && process.exitValue() == 0;
        } catch (Exception e) {
            pythonAvailable = false;
        }
    }

    @BeforeEach
    void setUp() throws Exception {
        assumeTrue(pythonAvailable, "环境无 python3，跳过脚本执行测试");
        runner = new SkillScriptRunner();
        ReflectionTestUtils.setField(runner, "packageDirConfig", tempDir.toString());
        ReflectionTestUtils.setField(runner, "executionEnabled", true);
        ReflectionTestUtils.setField(runner, "pythonCommand", "python3");
        ReflectionTestUtils.setField(runner, "defaultTimeoutSeconds", 30);
        ReflectionTestUtils.setField(runner, "maxTimeoutSeconds", 60);

        manifest = new SkillManifest();
        manifest.setId("runner-demo");
        manifest.setName("runner-demo");
        manifest.setTier(SkillTier.TOOL);
        manifest.setPromptSection("规则");
        Files.createDirectories(tempDir.resolve("runner-demo/scripts"));
    }

    private SkillScriptDecl script(String name, String fileName, int timeoutSeconds) {
        SkillScriptDecl decl = new SkillScriptDecl();
        decl.setName(name);
        decl.setEntry("scripts/" + fileName);
        decl.setTimeoutSeconds(timeoutSeconds);
        return decl;
    }

    private void writeScript(String fileName, String content) throws Exception {
        Files.write(tempDir.resolve("runner-demo/scripts").resolve(fileName),
                content.getBytes(StandardCharsets.UTF_8));
    }

    @Test
    void successContractParsesHintsAndData() throws Exception {
        writeScript("ok.py", String.join("\n",
                "import json, sys",
                "ctx = json.load(sys.stdin)",
                "assert ctx['defectType'] == 'SQL注入'",
                "print(json.dumps({'status': 'success', 'hints': ['拼接式SQL', '无参数化'],"
                        + " 'data': {'frames': 3}}, ensure_ascii=False))"));
        SkillScriptOutcome outcome = runner.run(manifest, script("ok", "ok.py", 0),
                Collections.<String, Object>singletonMap("defectType", "SQL注入"));
        assertTrue(outcome.isSuccess());
        assertEquals(0, outcome.getExitCode().intValue());
        assertEquals(2, outcome.getHints().size());
        assertTrue(outcome.getDataJson().contains("frames"));
    }

    @Test
    void nonJsonStdoutMarkedFailed() throws Exception {
        writeScript("raw.py", "print('not json')");
        SkillScriptOutcome outcome = runner.run(manifest, script("raw", "raw.py", 0),
                new HashMap<String, Object>());
        assertFalse(outcome.isSuccess());
        assertTrue(outcome.getMessage().contains("非合法 JSON"));
    }

    @Test
    void missingEntryFailsFast() {
        SkillScriptOutcome outcome = runner.run(manifest, script("ghost", "ghost.py", 0),
                new HashMap<String, Object>());
        assertFalse(outcome.isSuccess());
        assertTrue(outcome.getMessage().contains("不存在或越界"));
    }

    @Test
    void timeoutKillsLongRunningScript() throws Exception {
        writeScript("slow.py", String.join("\n",
                "import json, sys, time",
                "json.load(sys.stdin)",
                "time.sleep(30)",
                "print(json.dumps({'status': 'success'}))"));
        SkillScriptOutcome outcome = runner.run(manifest, script("slow", "slow.py", 1),
                new HashMap<String, Object>());
        assertFalse(outcome.isSuccess());
        assertTrue(outcome.isTimedOut());
    }

    @Test
    void stderrCapturedOnScriptException() throws Exception {
        writeScript("boom.py", "raise RuntimeError('boom')");
        SkillScriptOutcome outcome = runner.run(manifest, script("boom", "boom.py", 0),
                new HashMap<String, Object>());
        assertFalse(outcome.isSuccess());
        assertTrue(outcome.getExitCode() != 0);
        assertTrue(outcome.getStderrPreview().contains("boom"));
    }

    @Test
    void cliTextOutputBecomesSingleHint() throws Exception {
        writeScript("report.py", String.join("\n",
                "import sys",
                "target = sys.argv[1]",
                "print('## report for ' + target)"));
        SkillScriptDecl decl = script("report", "report.py", 0);
        decl.setRunMode(SkillScriptDecl.RUN_MODE_CLI);
        decl.setArgs(java.util.Collections.singletonList("{projectSourcePath}"));
        java.util.Map<String, Object> input = new HashMap<String, Object>();
        input.put("projectSourcePath", "/data/demo-src");
        SkillScriptOutcome outcome = runner.run(manifest, decl, input);
        assertTrue(outcome.isSuccess(), outcome.getMessage());
        assertEquals(1, outcome.getHints().size());
        assertTrue(outcome.getHints().get(0).contains("## report for /data/demo-src"));
    }

    @Test
    void cliJsonOutputBecomesData() throws Exception {
        writeScript("dump.py", "import sys; print('{\"findings\": 3}')");
        SkillScriptDecl decl = script("dump", "dump.py", 0);
        decl.setRunMode(SkillScriptDecl.RUN_MODE_CLI);
        decl.setOutput(SkillScriptDecl.OUTPUT_JSON);
        SkillScriptOutcome outcome = runner.run(manifest, decl, new HashMap<String, Object>());
        assertTrue(outcome.isSuccess(), outcome.getMessage());
        assertTrue(outcome.getDataJson().contains("findings"));
        assertTrue(outcome.getHints().isEmpty());
    }

    @Test
    void cliMissingPlaceholderRefusesToRun() throws Exception {
        writeScript("need_path.py", "import sys; print(sys.argv)");
        SkillScriptDecl decl = script("need_path", "need_path.py", 0);
        decl.setRunMode(SkillScriptDecl.RUN_MODE_CLI);
        decl.setArgs(java.util.Collections.singletonList("{projectSourcePath}"));
        // 上下文缺 projectSourcePath：拒绝执行（宁可不跑也不让脚本扫错目录）
        SkillScriptOutcome outcome = runner.run(manifest, decl, new HashMap<String, Object>());
        assertFalse(outcome.isSuccess());
        assertTrue(outcome.getMessage().contains("占位符"));
        assertTrue(outcome.getHints().isEmpty());
    }

    @Test
    void exportExtractedBeforeDisplayTruncation() throws Exception {
        // 大展示字段触发 4000 截断，export 块应先被摘出且不受截断影响
        writeScript("exp.py", String.join("\n",
                "import json, sys",
                "json.load(sys.stdin)",
                "payload = {'status': 'success', 'hints': ['h'], 'data': {",
                "    'blob': 'x' * 5000,",
                "    'export': {'filename': 'dep.csv', 'sections': [{'title': '漏洞明细',",
                "        'header': ['严重度'], 'rows': [['高危'], ['中危']]}]}}}",
                "print(json.dumps(payload, ensure_ascii=False))"));
        SkillScriptOutcome outcome = runner.run(manifest, script("exp", "exp.py", 0),
                new HashMap<String, Object>());
        assertTrue(outcome.isSuccess());
        assertTrue(outcome.getExportJson() != null && outcome.getExportJson().contains("dep.csv"),
                "export 应完整摘出: " + outcome.getExportJson());
        assertTrue(outcome.getExportJson().contains("漏洞明细"));
        assertTrue(outcome.getDataJson().contains("...(truncated)"), "剩余展示数据照旧截断");
        assertFalse(outcome.getDataJson().contains("export"), "展示数据不应再含 export 键");
    }

    @Test
    void oversizedExportDroppedWithMessage() throws Exception {
        ReflectionTestUtils.setField(runner, "maxExportJsonChars", 32);
        writeScript("bigexp.py", String.join("\n",
                "import json, sys",
                "json.load(sys.stdin)",
                "print(json.dumps({'status': 'success', 'hints': ['h'], 'data': {",
                "    'export': {'filename': 'dep.csv', 'sections': [{'rows': [['y' * 200]]}]}}}))"));
        SkillScriptOutcome outcome = runner.run(manifest, script("bigexp", "bigexp.py", 0),
                new HashMap<String, Object>());
        assertTrue(outcome.isSuccess());
        assertTrue(outcome.getExportJson() == null, "超限 export 应整块丢弃");
        assertTrue(outcome.getMessage().contains("已丢弃"), "message 应注明丢弃: " + outcome.getMessage());
    }

    @Test
    void ingestExtractedAlongsideExport() throws Exception {
        // export 与 ingest 并存：各自独立摘出，剩余展示数据照旧截断
        writeScript("ing.py", String.join("\n",
                "import json, sys",
                "json.load(sys.stdin)",
                "print(json.dumps({'status': 'success', 'hints': ['h'], 'data': {",
                "    'blob': 'x' * 5000,",
                "    'export': {'filename': 'a.csv', 'sections': [{'header': ['h'], 'rows': [['r']]}]},",
                "    'ingest': {'components': [{'ecosystem': 'Maven', 'packageName': 'g:a', 'version': '1'}],",
                "               'findings': [{'vulnId': 'GHSA-x', 'severity': 'CRITICAL'}]}}}))"));
        SkillScriptOutcome outcome = runner.run(manifest, script("ing", "ing.py", 0),
                new HashMap<String, Object>());
        assertTrue(outcome.isSuccess());
        assertTrue(outcome.getExportJson() != null && outcome.getExportJson().contains("a.csv"));
        assertTrue(outcome.getIngestJson() != null && outcome.getIngestJson().contains("GHSA-x"),
                "ingest 应完整摘出");
        assertTrue(outcome.getDataJson().contains("...(truncated)"));
        assertFalse(outcome.getDataJson().contains("ingest"));
    }

    @Test
    void oversizedIngestDroppedWithMessage() throws Exception {
        ReflectionTestUtils.setField(runner, "maxIngestJsonChars", 32);
        writeScript("biging.py", String.join("\n",
                "import json, sys",
                "json.load(sys.stdin)",
                "print(json.dumps({'status': 'success', 'hints': ['h'], 'data': {",
                "    'ingest': {'components': [{'packageName': 'y' * 200}]}}}))"));
        SkillScriptOutcome outcome = runner.run(manifest, script("biging", "biging.py", 0),
                new HashMap<String, Object>());
        assertTrue(outcome.isSuccess());
        assertTrue(outcome.getIngestJson() == null, "超限 ingest 应整块丢弃");
        assertTrue(outcome.getMessage().contains("已丢弃"));
    }

    @Test
    void exportOnlyDataStillCountsAsResult() throws Exception {
        // data 仅含 export（摘出后为空）也视为有效结果，不落「成功但未返回」
        writeScript("onlyexp.py", String.join("\n",
                "import json, sys",
                "json.load(sys.stdin)",
                "print(json.dumps({'status': 'success', 'data': {'export':",
                "    {'filename': 'a.csv', 'sections': [{'header': ['h'], 'rows': [['r']]}]}}}))"));
        SkillScriptOutcome outcome = runner.run(manifest, script("onlyexp", "onlyexp.py", 0),
                new HashMap<String, Object>());
        assertTrue(outcome.isSuccess());
        assertTrue(outcome.getExportJson() != null);
        assertTrue(outcome.getDataJson() == null);
        assertFalse(outcome.getMessage().contains("未返回"));
    }
}
