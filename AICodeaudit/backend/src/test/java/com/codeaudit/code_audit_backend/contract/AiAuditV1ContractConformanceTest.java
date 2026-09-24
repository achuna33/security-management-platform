package com.codeaudit.code_audit_backend.contract;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Collectors;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;

/**
 * ai-audit-v1 REST/SSE 契约对拍(微服务改造 M2 第一步,沿用 events/worker-v1 的
 * golden fixtures 治理模式):
 * <ul>
 *   <li>contracts/ai-audit-v1/fixtures 是 wire 格式唯一事实源,每个 fixture 必须映射到一个 schema;</li>
 *   <li>schema.required 字段必须出现在 fixture 中(REST 顶层 / SSE data 内);</li>
 *   <li>schema 中声明 const/enum 的字段,fixture 值必须满足;</li>
 *   <li>SSE fixture 包装为 {"sseEvent":..., "data":...},sseEvent 必须与 schema 的 x-sseEvent 匹配。</li>
 * </ul>
 * Go 版编排实现落地前,以同样的 fixture 做跨语言对拍。
 */
class AiAuditV1ContractConformanceTest {

    /** surefire 工作目录 = backend/,contracts 在仓库根。 */
    private static final Path CONTRACTS_DIR = Paths.get("..", "contracts", "ai-audit-v1");

    /** fixture 文件名(不含 .json) → schema 文件名(不含 .schema.json)。显式映射,禁止靠命名巧合。 */
    private static final Map<String, String> FIXTURE_TO_SCHEMA = new LinkedHashMap<String, String>() {
        {
            put("rest.hit-defects.job-create-response", "rest-hit-defects-job-create-response");
            put("rest.hit-defects.job-status", "rest-hit-defects-job-status");
            put("rest.hit-defects.job-cancel-response", "rest-hit-defects-job-cancel-response");
            put("rest.workflow.readiness.ready", "rest-workflow-readiness");
            put("rest.workflow.readiness.not-ready", "rest-workflow-readiness");
            put("rest.workflow.ensure-response", "rest-workflow-ensure-response");
            put("rest.supplement-methods.request", "rest-supplement-methods-request");
            put("rest.supplement-methods.response.ok", "rest-supplement-methods-response");
            put("rest.supplement-methods.response.error", "rest-supplement-methods-response");
            put("rest.test-dify.response", "rest-test-dify-response");
            put("rest.chat-queue.response", "rest-chat-queue-response");
            put("rest.chat-queue.clear-response", "rest-chat-queue-clear-response");
            put("rest.chat-history.response", "rest-chat-history-response");
            put("rest.chat-history.clear-response", "rest-chat-history-clear-response");
            put("rest.defects-paths.response", "rest-defects-paths-response");
            put("skill.submit-findings.request", "skill-submit-findings-request");
            put("sse.stream-chat.message.answer", "sse-stream-chat-message");
            put("sse.stream-chat.message.thinking", "sse-stream-chat-message");
            put("sse.stream-chat.message.error", "sse-stream-chat-message");
            put("sse.stream-chat.complete", "sse-stream-chat-complete");
            put("sse.stream-chat.heartbeat", "sse-stream-chat-heartbeat");
            put("sse.hit-defects.start", "sse-hit-defects-start");
            put("sse.hit-defects.stats", "sse-hit-defects-stats");
            put("sse.hit-defects.processing", "sse-hit-defects-processing");
            put("sse.hit-defects.prompt", "sse-hit-defects-prompt");
            put("sse.hit-defects.message.thinking", "sse-hit-defects-message");
            put("sse.hit-defects.ai_audit_saved", "sse-hit-defects-audit-result");
            put("sse.hit-defects.skipped", "sse-hit-defects-audit-result");
            put("sse.hit-defects.failed", "sse-hit-defects-audit-result");
            put("sse.hit-defects.audit_done", "sse-hit-defects-audit-done");
            put("sse.hit-defects.error", "sse-hit-defects-error");
        }
    };

    @Test
    void fixtureSetShouldMatchMappingAndEverySchemaShouldBeUsed() throws IOException {
        Assumptions.assumeTrue(Files.isDirectory(CONTRACTS_DIR), "contracts/ai-audit-v1 not available");
        assertEquals(new TreeMap<String, String>(FIXTURE_TO_SCHEMA).keySet(), fixturesOnDisk().keySet(),
                "fixtures 目录与 FIXTURE_TO_SCHEMA 映射必须一一对应(新增 fixture 先登记映射)");
        for (String schema : FIXTURE_TO_SCHEMA.values()) {
            assertTrue(Files.isRegularFile(schemaPath(schema)), "missing schema: " + schema);
        }
        // 反向:schema 目录里不允许存在无 fixture 引用的孤儿 schema
        Map<String, Path> schemasOnDisk = schemasOnDisk();
        assertEquals(new java.util.TreeSet<String>(FIXTURE_TO_SCHEMA.values()), schemasOnDisk.keySet(),
                "schema 目录存在无 fixture 引用的孤儿 schema,或缺少 schema 文件");
    }

    @Test
    void everyFixtureShouldSatisfySchemaRequiredConstAndEnum() throws IOException {
        Assumptions.assumeTrue(Files.isDirectory(CONTRACTS_DIR), "contracts/ai-audit-v1 not available");
        for (Map.Entry<String, String> entry : FIXTURE_TO_SCHEMA.entrySet()) {
            String fixtureName = entry.getKey();
            Object raw = JSON.parse(new String(Files.readAllBytes(
                    CONTRACTS_DIR.resolve("fixtures").resolve(fixtureName + ".json")), StandardCharsets.UTF_8));
            JSONObject schema = readJson(schemaPath(entry.getValue()));

            boolean sse = fixtureName.startsWith("sse.");
            // 数组根 fixture（如 chat-queue 响应）：逐元素对拍
            if (!sse && raw instanceof JSONArray) {
                JSONArray array = (JSONArray) raw;
                assertTrue(!array.isEmpty(), fixtureName + " must contain at least one element");
                // 数组根 schema 的元素约束在 items 上；自由结构元素（无 required/properties）跳过逐字段校验
                JSONObject itemSchema = schema.getJSONObject("items") != null
                        ? schema.getJSONObject("items") : schema;
                if (itemSchema.getJSONArray("required") == null
                        && itemSchema.getJSONObject("properties") == null) {
                    continue;
                }
                for (int i = 0; i < array.size(); i++) {
                    checkObject(fixtureName + "[" + i + "]", array.getJSONObject(i), itemSchema);
                }
                continue;
            }
            JSONObject fixture = (JSONObject) raw;
            JSONObject target = fixture;
            if (sse) {
                String sseEvent = fixture.getString("sseEvent");
                assertNotNull(sseEvent, fixtureName + " must declare sseEvent");
                String expected = schema.getString("x-sseEvent");
                assertNotNull(expected, entry.getValue() + " schema missing x-sseEvent");
                assertTrue(Arrays.stream(expected.split("\\|")).map(String::trim).collect(Collectors.toList())
                                .contains(sseEvent),
                        fixtureName + ": sseEvent '" + sseEvent + "' not in schema x-sseEvent '" + expected + "'");
                target = fixture.getJSONObject("data");
                assertNotNull(target, fixtureName + " must wrap payload in data");
            }

            checkObject(fixtureName, target, schema);
        }
    }

    /** 校验单个对象满足 schema 的 required/const/enum 约束。 */
    private void checkObject(String label, JSONObject target, JSONObject schema) {
        JSONArray required = schema.getJSONArray("required");
        assertNotNull(required, label + " schema missing required");
        for (Object field : required) {
            assertTrue(target.containsKey(String.valueOf(field)),
                    label + " missing required field '" + field + "'");
        }

        JSONObject properties = schema.getJSONObject("properties");
        if (properties != null) {
            for (String field : properties.keySet()) {
                if (!target.containsKey(field)) {
                    continue;
                }
                JSONObject prop = properties.getJSONObject(field);
                Object actual = target.get(field);
                if (prop.containsKey("const")) {
                    assertEquals(prop.get("const"), actual,
                            label + "." + field + " must equal schema const");
                }
                if (actual instanceof String && prop.containsKey("enum")) {
                    assertTrue(prop.getJSONArray("enum").contains(actual),
                            label + "." + field + " value '" + actual + "' not in schema enum");
                }
            }
        }
    }

    private Map<String, Path> fixturesOnDisk() throws IOException {
        Map<String, Path> byName = new TreeMap<String, Path>();
        try (java.util.stream.Stream<Path> files = Files.list(CONTRACTS_DIR.resolve("fixtures"))) {
            for (Path file : (Iterable<Path>) files::iterator) {
                String name = file.getFileName().toString();
                if (name.endsWith(".json")) {
                    byName.put(name.substring(0, name.length() - ".json".length()), file);
                }
            }
        }
        return byName;
    }

    private Map<String, Path> schemasOnDisk() throws IOException {
        Map<String, Path> byName = new TreeMap<String, Path>();
        try (java.util.stream.Stream<Path> files = Files.list(CONTRACTS_DIR.resolve("schema"))) {
            for (Path file : (Iterable<Path>) files::iterator) {
                String name = file.getFileName().toString();
                if (name.endsWith(".schema.json")) {
                    byName.put(name.substring(0, name.length() - ".schema.json".length()), file);
                }
            }
        }
        return byName;
    }

    private Path schemaPath(String schemaName) {
        return CONTRACTS_DIR.resolve("schema").resolve(schemaName + ".schema.json");
    }

    private JSONObject readJson(Path path) throws IOException {
        return JSON.parseObject(new String(Files.readAllBytes(path), StandardCharsets.UTF_8));
    }
}
