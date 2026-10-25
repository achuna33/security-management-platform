package com.codeaudit.code_audit_backend.analysis.benchmark;

import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.analysis.node.NodeCompatRegexDetector;
import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import org.junit.jupiter.api.Test;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-162/A4 · 多语言引擎口径（2026-10-23）：多语言种子语料上的<b>进程内引擎</b>冒烟基线。
 *
 * <p>语言×口径矩阵（详见《benchmark-precision-recall-基线实施方案.md》§多语言引擎口径）：
 * <ul>
 *   <li><b>Java</b>：进程内污点核 —— OWASP 198 例 golden 门禁（BenchmarkTaintEngineRunner）。</li>
 *   <li><b>Node</b>：进程内兜底 {@link NodeCompatRegexDetector}（冻结 2 规则：exec/eval）——
 *       本测试。语料 hit 面极窄（45 例种子中 1 例），定位是<b>冒烟门禁</b>（检测器活着、safe 零误报）
 *       并量化离线兜底能力上限，不构成统计基线。</li>
 *   <li><b>Go / C#</b>：引擎为 worker 型（GoDeep/.NET worker），纯 JVM 离线基准结构性不可行，
 *       归 testcontainers/worker 镜像 CI 轨道（先例：mysql-migration-it job）。</li>
 *   <li><b>PHP</b>：已有独立评测集 eval/php-sast（210 例标注 + docker eval-runner，
 *       P0 召回 100%/HIGH 误报 0% 已达标）——不重复建，统一报告页接线为后续项。</li>
 * </ul>
 */
class MultiLanguageSeedEngineSmokeTest {

    private static final File SEEDS_NODE = new File("../eval/benchmark-seeds/node");

    @Test
    void node进程内兜底_冒烟非平凡且safe零误报() throws Exception {
        assertTrue(SEEDS_NODE.isDirectory(), "node 种子语料缺失: " + SEEDS_NODE);
        Map<String, String> labelByFile = loadLabels("node");
        Map<String, Integer> hitsByFile = new HashMap<String, Integer>();
        for (UnifiedFinding finding : NodeCompatRegexDetector.scan(
                Paths.get(SEEDS_NODE.getAbsolutePath(), "cases"))) {
            String file = finding.getFile();
            Integer count = hitsByFile.get(file);
            hitsByFile.put(file, count == null ? 1 : count + 1);
        }

        int taintTp = 0;
        int taintFn = 0;
        int taintSafeFp = 0;
        int beyondMiss = 0;
        Set<String> detected = new HashSet<String>();
        for (Map.Entry<String, String> entry : labelByFile.entrySet()) {
            // NodeCompatRegexDetector 以 scan root 为基准 relativize（无 "cases/" 前缀）
            String file = entry.getKey();
            String category = entry.getValue().split("\\|")[0];
            boolean vulnerable = Boolean.parseBoolean(entry.getValue().split("\\|")[1]);
            boolean hit = hitsByFile.containsKey(file) || hitsByFile.containsKey("cases/" + file);
            if (hit) {
                detected.add(file);
            }
            if ("taint".equals(category)) {
                if (vulnerable && hit) {
                    taintTp++;
                } else if (vulnerable) {
                    taintFn++;
                } else if (hit) {
                    taintSafeFp++;
                }
            } else if (!hit) {
                beyondMiss++; // 规则外类别：进程内兜底如实计漏（能力上限口径，非退化）
            }
        }
        System.out.println("[node-compat-smoke] taint tp/fn=" + taintTp + "/" + taintFn
                + " safeFp=" + taintSafeFp + " 规则外漏报=" + beyondMiss
                + " hits=" + hitsByFile);
        // 冒烟非平凡：exec/eval 形态的 taint 真漏洞至少 1 例被检出（检测器活着）
        assertTrue(taintTp >= 1, "node 兜底检测器失效（exec/eval 形态零检出）");
        // 精度红线：safe 对照零误报
        assertTrue(taintSafeFp == 0, "node 兜底在 safe 对照上误报: " + detected);
    }

    /** labels.json → entryFile → "category|vulnerable"。 */
    private static Map<String, String> loadLabels(String lang) throws Exception {
        Map<String, String> out = new HashMap<String, String>();
        String json = new String(Files.readAllBytes(
                Paths.get("../eval/benchmark-seeds", lang, "labels.json")), StandardCharsets.UTF_8);
        for (Object item : JSONArray.parseArray(json)) {
            JSONObject obj = (JSONObject) item;
            out.put(obj.getString("entryFile"),
                    obj.getString("category") + "|" + obj.getBoolean("vulnerable"));
        }
        return out;
    }
}
