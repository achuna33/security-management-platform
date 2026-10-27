package com.codeaudit.code_audit_backend.audit.ai.engine.replay;

import org.junit.jupiter.api.Test;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-183 多框架夹具入库结构锁（评审后拷贝至 src/test/resources/llm-bench/frameworks-fixtures）。
 * 与 seeds60 的 {@link LlmBenchFixtureCorpusTest} 同款纪律：
 * <ul>
 *   <li>数量：×3 全量口径 ≥96（16 种子 × 2 模式 × 3 轮）；未入库时显式 SKIPPED；</li>
 *   <li>schema：requestHash/modelId/result.fullAnswer 齐备且 modelId=glm-4.5；</li>
 *   <li>蜜罐：任何夹具不得含 API Key（config/llm-benchmark.key 的值）——入库评审的机器闸。</li>
 * </ul>
 */
class FrameworksLlmBenchFixtureCorpusTest {

    private static final File DIR = new File("src/test/resources/llm-bench/frameworks-fixtures");
    private static final int EXPECTED_MIN = 96;

    @Test
    void 夹具数量_schema_与蜜罐闸() throws Exception {
        File[] fixtures = DIR.listFiles((d, n) -> n.endsWith(".json"));
        org.junit.jupiter.api.Assumptions.assumeTrue(fixtures != null && fixtures.length > 0,
                "夹具未入库（record 完成并人工评审后拷贝至 " + DIR + "）");
        assertTrue(fixtures.length >= EXPECTED_MIN,
                "×3 全量夹具应为 " + EXPECTED_MIN + "+，实际 " + fixtures.length);
        String apiKey = LlmBenchmarkHarness.KEY_FILE.isFile()
                ? new String(Files.readAllBytes(LlmBenchmarkHarness.KEY_FILE.toPath()), StandardCharsets.UTF_8).trim()
                : "";
        int bad = 0;
        for (File f : fixtures) {
            String text = new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8);
            com.alibaba.fastjson2.JSONObject d = com.alibaba.fastjson2.JSONObject.parseObject(text);
            if (!"glm-4.5".equals(d.getString("modelId"))
                    || d.getString("requestHash") == null
                    || d.getJSONObject("result") == null
                    || d.getJSONObject("result").getString("fullAnswer") == null) {
                bad++;
            }
            if (!apiKey.isEmpty() && text.contains(apiKey)) {
                throw new IllegalStateException("蜜罐命中：夹具泄漏 API Key " + f.getName());
            }
        }
        assertTrue(bad == 0, "schema 不合规夹具 " + bad + " 份");
    }
}
