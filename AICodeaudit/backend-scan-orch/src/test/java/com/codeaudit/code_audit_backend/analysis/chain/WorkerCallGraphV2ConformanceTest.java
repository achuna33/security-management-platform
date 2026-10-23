package com.codeaudit.code_audit_backend.analysis.chain;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * worker-call-graph/v2 契约一致性（多语言链证据方案 PR-1）。
 * <p>
 * fixtures（contracts/worker-v1/fixtures/worker-call-graph-v2.{csharp,node,go}.json）是
 * v2 信封的唯一事实源：cases 全部通过结构校验，violations 各自命中被测规则。
 * 校验器为手写结构断言（对齐 AuditChainContractConformanceTest 模式，仓库不引 JSON
 * Schema 运行时依赖）；schema 文件（worker-call-graph-v2.schema.json）与断言同源维护。
 */
class WorkerCallGraphV2ConformanceTest {

    private static final Path CONTRACT_DIR = Paths.get(System.getProperty("contract.dir",
            Paths.get("..", "contracts", "worker-v1", "fixtures").toString()));

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static final Set<String> LANGUAGES = new HashSet<String>(
            Arrays.asList("csharp", "javascript", "go"));
    private static final Set<String> ENTRY_TYPES = new HashSet<String>(Arrays.asList(
            "HTTP_ROUTE", "MQ_LISTENER", "CRON", "CLI", "RPC", "INTERNAL", "UNKNOWN"));
    private static final Set<String> EDGE_KINDS = new HashSet<String>(Arrays.asList(
            "STATIC_CALL", "DYNAMIC_DISPATCH", "REFLECTION", "ROUTE_BINDING", "CALLBACK_REG",
            "STORAGE_MEDIATED", "EVAL_INCLUDE", "AGENT_INFERRED", "UNKNOWN"));

    private static final List<String> FIXTURES = Arrays.asList(
            "worker-call-graph-v2.csharp.json",
            "worker-call-graph-v2.node.json",
            "worker-call-graph-v2.go.json");

    @BeforeAll
    static void fixturesMustExist() {
        for (String name : FIXTURES) {
            assertTrue(Files.exists(CONTRACT_DIR.resolve(name)),
                    "契约 fixture 缺失：" + CONTRACT_DIR.resolve(name));
        }
    }

    @Test
    void 正例信封全部通过结构校验() throws Exception {
        for (String name : FIXTURES) {
            JsonNode fixture = readFixture(name);
            for (JsonNode caseNode : fixture.path("cases")) {
                if (!caseNode.path("shouldValidate").asBoolean(false)) {
                    continue;
                }
                List<String> violations = validate(caseNode.path("envelope"));
                assertTrue(violations.isEmpty(), name + "/" + caseNode.path("name").asText()
                        + " 应通过校验，实际违规: " + violations);
            }
        }
    }

    @Test
    void 负例信封各自命中违规规则() throws Exception {
        for (String name : FIXTURES) {
            JsonNode fixture = readFixture(name);
            for (JsonNode violationNode : fixture.path("violations")) {
                List<String> violations = validate(violationNode.path("envelope"));
                assertFalse(violations.isEmpty(),
                        name + "/" + violationNode.path("name").asText() + " 应命中违规");
            }
        }
    }

    private static JsonNode readFixture(String name) throws Exception {
        return MAPPER.readTree(new String(Files.readAllBytes(CONTRACT_DIR.resolve(name)),
                StandardCharsets.UTF_8));
    }

    /** 手写结构校验：返回违规列表（空=通过）。与 worker-call-graph-v2.schema.json 同源。 */
    private static List<String> validate(JsonNode envelope) {
        List<String> violations = new ArrayList<String>();
        String language = envelope.path("language").asText("");
        String engine = envelope.path("engine").asText("");

        if (!"worker-call-graph/v2".equals(envelope.path("schemaVersion").asText())) {
            violations.add("schemaVersion 必须是 worker-call-graph/v2");
        }
        if (!LANGUAGES.contains(language)) {
            violations.add("language 非法: " + language);
        }
        // language ↔ engine 配对
        String expectedEngine = "csharp".equals(language) ? "CSHARP_SAST"
                : "javascript".equals(language) ? "NODE_SAST"
                : "go".equals(language) ? "GO_DEEP" : null;
        if (expectedEngine != null && !expectedEngine.equals(engine)) {
            violations.add("language/engine 不配对: " + language + "/" + engine);
        }

        JsonNode sink = envelope.get("sink");
        if (sink != null && sink.isObject()
                && sink.path("logicalId").asText("").trim().isEmpty()) {
            violations.add("sink.logicalId 必填");
        }

        JsonNode chains = envelope.path("chains");
        if (chains.isArray()) {
            for (JsonNode chain : chains) {
                validateChain(chain, language, violations);
            }
        }

        // 兼容投影硬约束：顶层 relationship 引用的键节点 properties 值全字符串
        String relationship = envelope.path("relationship").asText(null);
        if (relationship != null && !relationship.isEmpty()) {
            for (String key : relationship.split("->")) {
                JsonNode properties = envelope.path(key.trim()).path("properties");
                if (!properties.isObject()) {
                    continue;
                }
                properties.fields().forEachRemaining(field -> {
                    if (!field.getValue().isTextual()) {
                        violations.add("兼容投影属性 " + key + "." + field.getKey()
                                + " 必须是字符串（AI 侧按 Map<String,String> 消费）");
                    }
                });
            }
        }

        // JS 无参数类型禁止伪造 paramTypes（方案 §6.2 关键口径）
        if ("javascript".equals(language) && chains.isArray()) {
            for (JsonNode chain : chains) {
                for (JsonNode node : chain.path("nodes")) {
                    if (node.has("paramTypes")) {
                        violations.add("JS 节点禁止伪造 paramTypes（keyQuality 应为 LOGICAL_ID）");
                    }
                }
            }
        }
        return violations;
    }

    private static void validateChain(JsonNode chain, String language, List<String> violations) {
        JsonNode nodes = chain.path("nodes");
        if (!nodes.isArray() || nodes.size() == 0) {
            violations.add("chains[].nodes 至少 1 个节点");
            return;
        }
        for (JsonNode node : nodes) {
            if (node.path("logicalId").asText("").trim().isEmpty()) {
                violations.add("nodes[].logicalId 必填");
            }
            JsonNode line = node.get("line");
            if (line != null && !line.canConvertToInt()) {
                violations.add("nodes[].line 必须可转整数");
            }
        }
        JsonNode entry = chain.get("entry");
        if (entry != null && entry.isObject()
                && !ENTRY_TYPES.contains(entry.path("type").asText(""))) {
            violations.add("entry.type 非法: " + entry.path("type").asText());
        }
        JsonNode edges = chain.path("edges");
        if (edges.isArray()) {
            for (JsonNode edge : edges) {
                if (edge.path("from").asText("").trim().isEmpty()
                        || edge.path("to").asText("").trim().isEmpty()) {
                    violations.add("edges[].from/to 必填");
                }
                String kind = edge.path("kind").asText(null);
                if (kind != null && !EDGE_KINDS.contains(kind)) {
                    violations.add("edges[].kind 非法: " + kind);
                }
            }
        }
        JsonNode coverage = chain.get("coverage");
        if (coverage != null && coverage.isObject()) {
            String status = coverage.path("status").asText("");
            if (!"COMPLETE".equals(status) && !"BOUNDED".equals(status)) {
                violations.add("coverage.status 非法: " + status);
            }
            if ("BOUNDED".equals(status)) {
                if (coverage.path("boundKind").asText("").isEmpty()
                        || coverage.path("reason").asText("").isEmpty()
                        || !coverage.has("boundValue")) {
                    violations.add("BOUNDED 必带 boundKind+boundValue+reason（不许静默截断）");
                }
            }
        }
    }
}
