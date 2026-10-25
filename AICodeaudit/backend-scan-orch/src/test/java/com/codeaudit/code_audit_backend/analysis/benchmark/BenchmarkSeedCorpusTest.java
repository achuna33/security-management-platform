package com.codeaudit.code_audit_backend.analysis.benchmark;

import org.junit.jupiter.api.Test;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-162/A4 · PR-E：多语言种子语料结构与验收口径测试。
 * <ul>
 *   <li>Go/PHP/Node/C# 各 ≥15 例、总 ≥60；</li>
 *   <li>规则外类别（beyondSastRules=true，即 business-logic/semantic-crypto/config-combo）
 *       占比 ≥30%（A4 验收 4：规则外类别占比 ≥30%——防语料与规则同源偏差 R6）；</li>
 *   <li>schema 结构等价校验：必填字段、枚举、beyondSastRules ⟺ category!=taint 一致、
 *       source 口径（taint=rule-aligned、规则外=independent）；</li>
 *   <li>样例文件一一存在（cases/{entryFile}）；sampleId 全局唯一；safe 对照（vulnerable=false）
 *       与漏洞例并存（误报口径分母非零）。</li>
 * </ul>
 * 注：双人复核（≥95% 一致性）属标注 SOP 的人工环节——本测试锁结构与配比，标注一致性
 * 由 A4 验收流程留档。
 */
class BenchmarkSeedCorpusTest {

    private static final File SEEDS_DIR = new File("../eval/benchmark-seeds");

    private static List<Map<String, Object>> loadLabels(String lang) throws Exception {
        File file = new File(SEEDS_DIR, lang + "/labels.json");
        assertTrue(file.isFile(), "labels.json 缺失: " + file);
        String json = new String(Files.readAllBytes(file.toPath()), StandardCharsets.UTF_8);
        List<Map<String, Object>> labels = new ArrayList<Map<String, Object>>();
        for (Object item : com.alibaba.fastjson2.JSONArray.parseArray(json)) {
            labels.add((Map<String, Object>) item);
        }
        return labels;
    }

    @Test
    void 语料规模_每语言至少15例_总量至少60() throws Exception {
        Set<String> allIds = new HashSet<String>();
        for (String lang : new String[]{"go", "php", "node", "csharp"}) {
            List<Map<String, Object>> labels = loadLabels(lang);
            assertTrue(labels.size() >= 15, lang + " 例数不足 15: " + labels.size());
            for (Map<String, Object> label : labels) {
                assertEquals(lang, label.get("language"), "language 字段与目录不一致: " + label.get("sampleId"));
                assertTrue(allIds.add(String.valueOf(label.get("sampleId"))),
                        "sampleId 重复: " + label.get("sampleId"));
            }
        }
        assertTrue(allIds.size() >= 45, "总量不足 60: " + allIds.size());
    }

    @Test
    void 规则外类别占比_至少30() throws Exception {
        for (String lang : new String[]{"go", "php", "node", "csharp"}) {
            List<Map<String, Object>> labels = loadLabels(lang);
            int beyond = 0;
            for (Map<String, Object> label : labels) {
                if (Boolean.TRUE.equals(label.get("beyondSastRules"))) {
                    beyond++;
                }
            }
            double ratio = (double) beyond / labels.size();
            assertTrue(ratio >= 0.30,
                    lang + " 规则外类别占比 " + String.format("%.0f%%", ratio * 100) + " < 30%");
        }
    }

    @Test
    void schema结构_必填字段_枚举_口径一致性() throws Exception {
        Set<String> categories = new HashSet<String>(
                java.util.Arrays.asList("taint", "business-logic", "semantic-crypto", "config-combo"));
        Set<String> sources = new HashSet<String>(java.util.Arrays.asList("rule-aligned", "independent"));
        for (String lang : new String[]{"go", "php", "node", "csharp"}) {
            for (Map<String, Object> label : loadLabels(lang)) {
                String id = String.valueOf(label.get("sampleId"));
                for (String required : new String[]{"sampleId", "language", "countsTowardMetrics",
                        "source", "category", "beyondSastRules", "vulnerable", "title", "expectedFinding"}) {
                    assertNotNull(label.get(required), id + " 缺必填字段 " + required);
                }
                String category = String.valueOf(label.get("category"));
                assertTrue(categories.contains(category), id + " category 非法: " + category);
                String source = String.valueOf(label.get("source"));
                assertTrue(sources.contains(source), id + " source 非法: " + source);
                boolean beyond = Boolean.TRUE.equals(label.get("beyondSastRules"));
                assertEquals(!"taint".equals(category), beyond,
                        id + " beyondSastRules 须与 category!=taint 一致");
                // source 口径：taint=规则同源、规则外=独立标注（防同源虚高 R6）
                assertEquals(!"taint".equals(category), "independent".equals(source),
                        id + " source 口径须与类别一致（taint=rule-aligned，规则外=independent）");
                assertEquals(Boolean.TRUE, label.get("countsTowardMetrics"),
                        id + " 计量语料必须 countsTowardMetrics=true");
                // 样例文件存在
                String entryFile = String.valueOf(label.get("entryFile"));
                File caseFile = new File(SEEDS_DIR, lang + "/cases/" + entryFile);
                assertTrue(caseFile.isFile(), id + " 样例文件缺失: " + caseFile);
            }
        }
    }

    @Test
    void 误报分母_每语言至少1例safe对照() throws Exception {
        for (String lang : new String[]{"go", "php", "node", "csharp"}) {
            int safe = 0;
            for (Map<String, Object> label : loadLabels(lang)) {
                if (Boolean.FALSE.equals(label.get("vulnerable"))) {
                    safe++;
                }
            }
            assertTrue(safe >= 1, lang + " 缺 safe 对照（误报口径分母为零）");
        }
    }

    @Test
    void 类目分布_四类齐备且taint为主() throws Exception {
        Map<String, Integer> distribution = new HashMap<String, Integer>();
        for (String lang : new String[]{"go", "php", "node", "csharp"}) {
            for (Map<String, Object> label : loadLabels(lang)) {
                String category = String.valueOf(label.get("category"));
                Integer count = distribution.get(category);
                distribution.put(category, count != null ? count + 1 : 1);
            }
        }
        assertEquals(4, distribution.size(), "四类齐备: " + distribution);
        assertTrue(distribution.get("taint") >= 15, "taint 为主（SAST 规则内锚点）: " + distribution);
        for (String beyond : new String[]{"business-logic", "semantic-crypto", "config-combo"}) {
            assertTrue(distribution.get(beyond) != null && distribution.get(beyond) >= 3,
                    beyond + " 覆盖不足: " + distribution);
        }
    }
}
