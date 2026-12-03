package com.codeaudit.code_audit_backend.contract;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.TreeMap;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;

/**
 * finding-registry-v1 REST 契约对拍(微服务改造 M3 第一步,沿用 worker-v1/events
 * 的 golden fixtures 治理模式,与 AiAuditV1ContractConformanceTest 同构):
 * <ul>
 *   <li>contracts/finding-registry-v1/fixtures 是 wire 格式唯一事实源,fixture↔schema 显式映射、双向配对;</li>
 *   <li>schema.required 字段必须出现在 fixture 中(数组根 fixture 逐元素校验);</li>
 *   <li>schema 中声明 enum 的字符串字段,fixture 值必须命中。</li>
 * </ul>
 */
class FindingRegistryV1ContractConformanceTest {

    /** surefire 工作目录 = backend/,contracts 在仓库根。 */
    private static final Path CONTRACTS_DIR = Paths.get("..", "contracts", "finding-registry-v1");

    /** fixture 文件名(不含 .json) → schema 文件名(不含 .schema.json)。显式映射,禁止靠命名巧合。 */
    private static final Map<String, String> FIXTURE_TO_SCHEMA = new LinkedHashMap<String, String>() {
        {
            put("rest.findings.list-response", "finding-list-response");
            put("rest.findings.detail", "finding-dto");
            put("rest.findings.update-status-request", "finding-update-status-request");
            put("rest.findings.batch-status-request", "finding-batch-status-request");
            put("rest.findings.batch-status-result", "finding-batch-status-result");
            put("rest.findings.comment", "finding-comment");
            put("rest.findings.comment-request", "finding-comment-request");
            put("rest.finding-evidence.list", "finding-evidence");
            put("rest.gate.evaluate-request", "gate-evaluate-request");
            put("rest.gate.evaluate-response.blocked", "gate-evaluate-response");
            put("rest.gate.evaluate-response.passed", "gate-evaluate-response");
            put("rest.findings.pending-auto-close", "finding-dto");
            put("rest.findings.activity", "finding-activity-log");
            put("rest.findings.diff-response", "finding-diff-response");
            put("rest.findings.backfill-result", "finding-merge-result");
            put("rest.ops-metrics.response", "ops-metrics-response");
            put("rest.findings.assign-request", "finding-assign-request");
            put("rest.findings.update-severity-request", "finding-update-severity-request");
            put("rest.gate.policy", "gate-policy");
            // 结果体验重做（2026-12）：轻量行、下一步计数、修复点聚合、可指派用户、只记流水的两个动作、JSON 错误体、共享测试向量
            put("rest.findings.list-light-response", "finding-list-response");
            put("rest.findings.update-status-request.with-expiry", "finding-update-status-request");
            put("rest.findings.next-step-counts", "finding-next-step-counts-response");
            put("rest.findings.fix-clusters", "finding-fix-clusters-response");
            put("rest.findings.assignable-users", "finding-assignable-users");
            put("rest.findings.ai-dissent-request", "finding-ai-dissent-request");
            put("rest.findings.ai-dissent-response", "finding-activity-log");
            put("rest.findings.retest-request-request", "finding-retest-request-request");
            put("rest.findings.retest-request-response", "finding-activity-log");
            put("rest.findings.diff-error-response", "finding-error-response");
            put("next-step.vectors", "next-step-vectors");
            // P1 管理视角与报告增强（2026-12）：台账口径聚合、导出前预估（api.md §7 / §8）
            put("rest.dashboard.governance-response", "dashboard-governance-response");
            put("rest.vulnerabilities.report-estimate-response", "vulnerability-report-estimate-response");
            // 结果体验 v2（TODO-240，2026-12）：复测闭环、AI 校准、最小埋点、跨项目台账
            put("rest.retests.summary-response", "retest-summary-response");
            put("rest.ai-calibration.response", "ai-calibration-response");
            put("rest.usage-events.request", "usage-event-request");
            put("rest.finding-ledger.list-response", "finding-ledger-response");
            put("rest.finding-ledger.next-step-counts", "finding-ledger-next-step-counts-response");
        }
    };

    @Test
    void fixtureSetShouldMatchMappingAndEverySchemaShouldBeUsed() throws IOException {
        Assumptions.assumeTrue(Files.isDirectory(CONTRACTS_DIR), "contracts/finding-registry-v1 not available");
        assertEquals(new TreeMap<String, String>(FIXTURE_TO_SCHEMA).keySet(), fixturesOnDisk().keySet(),
                "fixtures 目录与 FIXTURE_TO_SCHEMA 映射必须一一对应(新增 fixture 先登记映射)");
        for (String schema : FIXTURE_TO_SCHEMA.values()) {
            assertTrue(Files.isRegularFile(schemaPath(schema)), "missing schema: " + schema);
        }
        assertEquals(new java.util.TreeSet<String>(FIXTURE_TO_SCHEMA.values()), schemasOnDisk().keySet(),
                "schema 目录存在无 fixture 引用的孤儿 schema,或缺少 schema 文件");
    }

    @Test
    void everyFixtureShouldSatisfySchemaRequiredAndEnum() throws IOException {
        Assumptions.assumeTrue(Files.isDirectory(CONTRACTS_DIR), "contracts/finding-registry-v1 not available");
        for (Map.Entry<String, String> entry : FIXTURE_TO_SCHEMA.entrySet()) {
            String fixtureName = entry.getKey();
            Object fixture = JSON.parse(read(CONTRACTS_DIR.resolve("fixtures").resolve(fixtureName + ".json")));
            JSONObject schema = readJson(schemaPath(entry.getValue()));

            JSONArray required = schema.getJSONArray("required");
            assertNotNull(required, entry.getValue() + " schema missing required");

            if (fixture instanceof JSONArray) {
                JSONArray array = (JSONArray) fixture;
                assertTrue(!array.isEmpty(), fixtureName + " must contain at least one element");
                for (int i = 0; i < array.size(); i++) {
                    checkObject(fixtureName + "[" + i + "]", array.getJSONObject(i), required,
                            schema.getJSONObject("properties"));
                }
            } else {
                checkObject(fixtureName, (JSONObject) fixture, required, schema.getJSONObject("properties"));
            }
        }
    }

    @Test
    void diffCheckToolAndExportSqlShouldBePresent() {
        Assumptions.assumeTrue(Files.isDirectory(CONTRACTS_DIR), "contracts/finding-registry-v1 not available");
        // 方案 §6.3 专项验收工具:FK 切断前后的 finding 明细 diff 脚本与导出 SQL 必须随契约入库
        assertTrue(Files.isRegularFile(CONTRACTS_DIR.resolve("tools").resolve("finding_diff_check.py")),
                "missing finding_diff_check.py");
        assertTrue(Files.isRegularFile(CONTRACTS_DIR.resolve("tools").resolve("export-findings.sql")),
                "missing export-findings.sql");
    }

    private void checkObject(String label, JSONObject target, JSONArray required, JSONObject properties) {
        for (Object field : required) {
            assertTrue(target.containsKey(String.valueOf(field)),
                    label + " missing required field '" + field + "'");
        }
        if (properties == null) {
            return;
        }
        for (String field : properties.keySet()) {
            if (!target.containsKey(field)) {
                continue;
            }
            JSONObject prop = properties.getJSONObject(field);
            Object actual = target.get(field);
            if (actual instanceof String && prop.containsKey("enum")) {
                assertTrue(prop.getJSONArray("enum").contains(actual),
                        label + "." + field + " value '" + actual + "' not in schema enum");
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

    private String read(Path path) throws IOException {
        return new String(Files.readAllBytes(path), StandardCharsets.UTF_8);
    }

    private JSONObject readJson(Path path) throws IOException {
        return JSON.parseObject(read(path));
    }
}
