package com.codeaudit.javaanalysisworker;

import com.codeaudit.javaanalysisworker.common.WorkerErrorCode;
import com.codeaudit.javaanalysisworker.common.WorkerErrorResponses;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * worker-v1 错误契约对拍（TODO-017）：钉死本地镜像枚举与
 * contracts/worker-v1/schema/error.schema.json + fixtures/error-*.json 的一致性。
 * 平台枚举 / Go worker / 本模块任一侧新增或改名错误码，此测试变红。
 */
class WorkerErrorContractTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Path CONTRACT_DIR = Paths.get(System.getProperty("contract.dir",
            Paths.get("..", "contracts", "worker-v1").toString()));

    @BeforeAll
    static void contractDirMustExist() {
        assertTrue(Files.isDirectory(CONTRACT_DIR), () ->
                "契约目录不存在: " + CONTRACT_DIR.toAbsolutePath());
    }

    @Test
    void mirrorEnumMatchesSchemaErrorCodeSet() throws Exception {
        JsonNode schema = MAPPER.readTree(
                Files.readAllBytes(CONTRACT_DIR.resolve("schema/error.schema.json")));
        JsonNode enumNode = schema.path("properties").path("errorCode").path("enum");
        assertTrue(enumNode.isArray() && enumNode.size() > 0, "schema errorCode enum 缺失");

        Set<String> schemaCodes = new HashSet<>();
        for (JsonNode item : enumNode) {
            schemaCodes.add(item.asText());
        }
        Set<String> localCodes = new HashSet<>();
        for (WorkerErrorCode code : WorkerErrorCode.values()) {
            localCodes.add(code.getCode());
        }
        // 双向集合对拍：漂移任一方向都拦截
        assertEquals(schemaCodes, localCodes,
                "本地 WorkerErrorCode 与 worker-v1 error.schema enum 不一致");
        // 负向探针：非法码必然不在集合内（防御 fixture/enum 双双拼错）
        assertFalse(schemaCodes.contains("NOT_A_REAL_CODE"));
    }

    @Test
    void fixturesPinHttpRetryableAndWirePerCode() throws Exception {
        List<Path> fixtures = errorFixtures();
        assertEquals(WorkerErrorCode.values().length, fixtures.size(),
                "error fixtures 数量应与镜像枚举一一对应");
        for (Path fixture : fixtures) {
            JsonNode golden = MAPPER.readTree(
                    new String(Files.readAllBytes(fixture), StandardCharsets.UTF_8));
            String wire = golden.path("errorCode").asText();
            WorkerErrorCode code = WorkerErrorCode.valueOf(wire);
            assertEquals(false, golden.path("success").asBoolean(true), fixture + " success 必须为 false");
            assertTrue(golden.hasNonNull("message") && !golden.path("message").asText().isEmpty(),
                    fixture + " message 必填非空");
            assertEquals(code.isRetryable(), golden.path("retryable").asBoolean(),
                    fixture + " retryable 与镜像枚举不一致");
            Map<String, Object> produced = WorkerErrorResponses.of(code, golden.path("message").asText());
            assertEquals(wire, produced.get("errorCode"));
            assertEquals(code.isRetryable(), produced.get("retryable"));
            assertEquals(Boolean.FALSE, produced.get("success"));
            assertTrue(((String) produced.get("requestId")).matches("[0-9a-f]{8}"));
            assertFalse(produced.containsKey("error"), "禁止保留旧 error 字段方言");
        }
    }

    @Test
    void requiredFieldsAreExactlyTheContractSet() throws Exception {
        JsonNode schema = MAPPER.readTree(
                Files.readAllBytes(CONTRACT_DIR.resolve("schema/error.schema.json")));
        Set<String> required = new HashSet<>();
        schema.path("required").forEach(node -> required.add(node.asText()));
        assertEquals(new HashSet<>(java.util.Arrays.asList(
                "success", "errorCode", "message", "retryable")), required);

        // 本地工厂产物字段必须落在 schema properties 集合内（additionalProperties:false 的对偶校验）
        Set<String> allowed = new HashSet<>();
        Iterator<Map.Entry<String, JsonNode>> fields = schema.path("properties").fields();
        while (fields.hasNext()) {
            allowed.add(fields.next().getKey());
        }
        Map<String, Object> body = WorkerErrorResponses.of(WorkerErrorCode.UNAUTHORIZED, "unauthorized");
        for (String key : body.keySet()) {
            assertTrue(allowed.contains(key), "失败体字段超出契约: " + key);
        }
    }

    private static List<Path> errorFixtures() throws Exception {
        Path dir = CONTRACT_DIR.resolve("fixtures");
        List<Path> result = new ArrayList<>();
        try (java.util.stream.Stream<Path> stream = Files.list(dir)) {
            stream.filter(path -> {
                        String name = path.getFileName().toString();
                        return name.startsWith("error-") && name.endsWith(".json");
                    })
                    .sorted()
                    .forEach(result::add);
        }
        if (result.isEmpty()) {
            fail("error fixtures 缺失: " + dir.toAbsolutePath());
        }
        return result;
    }
}
