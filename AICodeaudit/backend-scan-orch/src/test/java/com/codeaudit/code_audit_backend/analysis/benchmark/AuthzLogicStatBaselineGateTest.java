package com.codeaudit.code_audit_backend.analysis.benchmark;

import org.junit.jupiter.api.Test;

import java.io.File;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-190 权限绕过/越权/逻辑漏洞统计基准门禁（TODO-185 golden 门禁的缺失型控制维度）。
 * <ul>
 *   <li>结构锁定：manifest 每例文件存在、语言覆盖 java+go、≥3 组、≥7 类目，
 *       每类目 ≥1 漏洞 + ≥1 safe 对照（误报口径分母非零——safe 对照纪律）；</li>
 *   <li>基线生成口：跑 33 例产出单口径 baseline JSON（落 target/ 供评审入库；
 *       golden 已入库 authz-logic-stat/baseline.json，确定性执行字节级一致）；</li>
 *   <li>回归门：overall/每组 precision/recall 低于基线 − MAX_DROP(0.05) 即红；
 *       perCategory 维度基线有检出的类目当前检出不得归零（规则识别活性）；
 *       manifest 哈希防语料漂移。</li>
 * </ul>
 * 口径声明见 {@link AuthzLogicStatBenchmarkRunner}（Servlet getParameter 形态 IDOR、
 * Go JWT Keyfunc 形态为已知边界，如实计 FN）。
 */
class AuthzLogicStatBaselineGateTest {

    @Test
    void corpusStructureLocked() throws Exception {
        java.util.List<AuthzLogicStatBenchmarkRunner.CaseEntry> cases =
                AuthzLogicStatBenchmarkRunner.manifestCases();
        assertTrue(cases.size() >= 30, "语料规模不足: " + cases.size());

        Set<String> languages = new HashSet<String>();
        Set<String> groups = new HashSet<String>();
        Set<String> categories = new HashSet<String>();
        Set<String> vulnCategories = new HashSet<String>();
        Set<String> safeCategories = new HashSet<String>();
        Set<String> safeGroups = new HashSet<String>();
        Set<String> names = new HashSet<String>();
        for (AuthzLogicStatBenchmarkRunner.CaseEntry c : cases) {
            assertTrue(new File(AuthzLogicStatBenchmarkRunner.CORPUS_DIR, c.file).exists(),
                    "用例文件缺失: " + c.file);
            assertTrue(!c.ruleCode.isEmpty(), "ruleCode 必填（单口径按类型命中计分）: " + c.name);
            assertTrue(names.add(c.name), "用例名重复: " + c.name);
            languages.add(c.language);
            groups.add(c.group);
            categories.add(c.category);
            if (c.vulnerable) {
                vulnCategories.add(c.category);
            } else {
                safeCategories.add(c.category);
                safeGroups.add(c.group);
            }
        }
        assertTrue(languages.contains("java") && languages.contains("go"),
                "语言轨道应为 java+go: " + languages);
        assertEquals(java.util.Arrays.asList("authz-bypass", "idor", "logic"),
                new java.util.ArrayList<String>(new java.util.TreeSet<String>(groups)),
                "组维度应为权限绕过/越权/逻辑三组");
        assertTrue(categories.size() >= 7, "类目维度不足: " + categories.size());
        // safe 对照纪律：每类目既有漏洞又有 safe（该类目误报口径分母非零），每组有 safe
        assertEquals(categories, safeCategories, "存在无 safe 对照的类目（误报口径分母为零）");
        assertEquals(vulnCategories, categories, "存在无漏洞样本的类目");
        assertEquals(groups, safeGroups, "存在无 safe 对照的组");
    }

    @Test
    void baselineGeneratorProducesDeterministicJson() throws Exception {
        AuthzLogicStatBenchmarkRunner.Report report = AuthzLogicStatBenchmarkRunner.run();
        String json = report.toBaselineJson();
        assertTrue(json.contains("authz-logic-baseline/1"), "schema 版本标记缺失");
        assertTrue(json.contains(report.manifestSha256), "manifest 哈希入 golden（语料漂移可检测）");
        File out = new File("target/authz-logic-baseline.json");
        try (PrintWriter writer = new PrintWriter(out, StandardCharsets.UTF_8.name())) {
            writer.write(json);
        }
        // 单口径非平凡：有真阳性；三组均有检出维度（活性面——组级识别整体失效必须红）
        assertTrue(report.overall.tp > 0, "行级口径应检出真阳性");
        assertTrue(report.perGroup.size() >= 3, "组维度不足: " + report.perGroup.size());
        int groupsDetected = 0;
        for (BenchmarkTaintEngineRunner.Cell cell : report.perGroup.values()) {
            if (cell.tp + cell.fp > 0) {
                groupsDetected++;
            }
        }
        assertEquals(3, groupsDetected, "三组（权限绕过/越权/逻辑）均应有检出");
    }

    @Test
    void goldenBaselineMatchesCurrentRun() throws Exception {
        File golden = AuthzLogicStatBenchmarkRunner.GOLDEN_FILE;
        assertTrue(golden.exists(),
                "golden baseline.json 未入库——先跑 baselineGeneratorProducesDeterministicJson 并评审后拷贝");
        com.alibaba.fastjson2.JSONObject baseline = com.alibaba.fastjson2.JSONObject.parseObject(
                new String(java.nio.file.Files.readAllBytes(golden.toPath()), StandardCharsets.UTF_8));

        AuthzLogicStatBenchmarkRunner.Report report = AuthzLogicStatBenchmarkRunner.run();
        assertEquals(baseline.getString("manifestSha256"), report.manifestSha256,
                "authz-logic 语料 manifest 哈希与 golden 不一致——语料已变，须重生成 baseline.json 并评审");

        // overall 不回退
        com.alibaba.fastjson2.JSONObject baseOverall = baseline.getJSONObject("overall");
        assertNotNull(baseOverall, "baseline 缺 overall");
        assertTrue(report.overall.precision() + 1e-9 >= baseOverall.getDoubleValue("precision") - BenchmarkTaintEngineRunner.MAX_DROP,
                "overall precision 回退超阈值: " + report.overall.precision() + " < " + baseOverall.getDoubleValue("precision") + " -0.05");
        assertTrue(report.overall.recall() + 1e-9 >= baseOverall.getDoubleValue("recall") - BenchmarkTaintEngineRunner.MAX_DROP,
                "overall recall 回退超阈值: " + report.overall.recall() + " < " + baseOverall.getDoubleValue("recall") + " -0.05");

        // 组维度不回退（权限绕过/越权/逻辑三组各自的 P/R 门）
        com.alibaba.fastjson2.JSONObject baseGroups = baseline.getJSONObject("perGroup");
        assertNotNull(baseGroups, "baseline 缺 perGroup");
        for (java.util.Map.Entry<String, Object> e : baseGroups.entrySet()) {
            com.alibaba.fastjson2.JSONObject baseGroup = (com.alibaba.fastjson2.JSONObject) e.getValue();
            BenchmarkTaintEngineRunner.Cell current = report.perGroup.get(e.getKey());
            assertNotNull(current, "组维度缺失: " + e.getKey());
            assertTrue(current.precision() + 1e-9 >= baseGroup.getDoubleValue("precision") - BenchmarkTaintEngineRunner.MAX_DROP,
                    "组 " + e.getKey() + " precision 回退超阈值");
            assertTrue(current.recall() + 1e-9 >= baseGroup.getDoubleValue("recall") - BenchmarkTaintEngineRunner.MAX_DROP,
                    "组 " + e.getKey() + " recall 回退超阈值");
        }

        // 规则识别活性：基线有检出的类目，当前检出不得归零
        com.alibaba.fastjson2.JSONObject baseCats = baseline.getJSONObject("perCategory");
        assertNotNull(baseCats, "baseline 缺 perCategory");
        for (java.util.Map.Entry<String, Object> e : baseCats.entrySet()) {
            com.alibaba.fastjson2.JSONObject baseCat = (com.alibaba.fastjson2.JSONObject) e.getValue();
            int baseDetections = baseCat.getIntValue("tp") + baseCat.getIntValue("fp");
            if (baseDetections == 0) {
                continue;
            }
            BenchmarkTaintEngineRunner.Cell current = report.perCategory.get(e.getKey());
            assertNotNull(current, "类目维度缺失: " + e.getKey());
            assertTrue(current.tp + current.fp > 0,
                    "类目 " + e.getKey() + " 识别失效（基线检出 " + baseDetections + "、当前归零）");
        }
    }
}
