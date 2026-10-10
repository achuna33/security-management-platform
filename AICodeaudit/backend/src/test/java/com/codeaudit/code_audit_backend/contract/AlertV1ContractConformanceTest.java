package com.codeaudit.code_audit_backend.contract;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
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
 * alert-v1 契约对拍（P2 告警接线）：fixture↔schema 一一对应，
 * required/const/enum 逐字段校验，字段改名必须先改契约再改代码。
 */
class AlertV1ContractConformanceTest {

    private static final Path CONTRACTS_DIR = Paths.get("..", "contracts", "alert-v1");

    private static final Map<String, String> FIXTURE_TO_SCHEMA = new LinkedHashMap<String, String>() {
        {
            put("alerts.query.response", "alerts-query-response");
            put("alert.triggered", "alert-triggered-payload");
        }
    };

    @Test
    void fixtureSetShouldMatchMappingAndEverySchemaShouldBeUsed() throws IOException {
        Assumptions.assumeTrue(Files.isDirectory(CONTRACTS_DIR), "contracts/alert-v1 not available");
        assertEquals(new TreeMap<String, String>(FIXTURE_TO_SCHEMA).keySet(), fixturesOnDisk().keySet());
        Map<String, Path> schemas = schemasOnDisk();
        assertEquals(new java.util.TreeSet<String>(FIXTURE_TO_SCHEMA.values()), schemas.keySet());
    }

    @Test
    void everyFixtureShouldSatisfySchemaRequiredConstAndEnum() throws IOException {
        Assumptions.assumeTrue(Files.isDirectory(CONTRACTS_DIR), "contracts/alert-v1 not available");
        for (Map.Entry<String, String> entry : FIXTURE_TO_SCHEMA.entrySet()) {
            Object raw = JSON.parse(new String(Files.readAllBytes(
                    CONTRACTS_DIR.resolve("fixtures").resolve(entry.getKey() + ".json")), StandardCharsets.UTF_8));
            JSONObject schema = readJson(schemaPath(entry.getValue()));
            checkObject(entry.getKey(), (JSONObject) raw, schema);
        }
    }

    @Test
    void renamingRequiredFixtureFieldFailsConformance() throws IOException {
        Assumptions.assumeTrue(Files.isDirectory(CONTRACTS_DIR), "contracts/alert-v1 not available");
        JSONObject fixture = readJson(CONTRACTS_DIR.resolve("fixtures").resolve("alert.triggered.json"));
        JSONObject schema = readJson(schemaPath("alert-triggered-payload"));
        fixture.remove("ruleKey");
        fixture.put("rule_key", "engine_queue_depth");
        AssertionError error = assertThrows(AssertionError.class,
                () -> checkObject("drifted", fixture, schema));
        assertTrue(error.getMessage().contains("ruleKey"));
    }

    @Test
    void severityEnumShouldRejectUnknownValue() throws IOException {
        Assumptions.assumeTrue(Files.isDirectory(CONTRACTS_DIR), "contracts/alert-v1 not available");
        JSONObject fixture = readJson(CONTRACTS_DIR.resolve("fixtures").resolve("alert.triggered.json"));
        JSONObject schema = readJson(schemaPath("alert-triggered-payload"));
        fixture.put("severity", "fatal");
        AssertionError error = assertThrows(AssertionError.class,
                () -> checkObject("bad-severity", fixture, schema));
        assertTrue(error.getMessage().contains("severity"));
    }

    private void checkObject(String label, JSONObject target, JSONObject schema) {
        JSONArray required = schema.getJSONArray("required");
        org.junit.jupiter.api.Assertions.assertNotNull(required, label + " schema missing required");
        for (Object field : required) {
            assertTrue(target.containsKey(String.valueOf(field)),
                    label + " missing required field '" + field + "'");
        }
        JSONObject properties = schema.getJSONObject("properties");
        if (properties == null) {
            return;
        }
        for (String field : properties.keySet()) {
            if (!target.containsKey(field)) {
                continue;
            }
            JSONObject prop = properties.getJSONObject(field);
            Object actual = target.get(field);
            if (prop.containsKey("const")) {
                assertEquals(prop.get("const"), actual, label + "." + field + " must equal schema const");
            }
            if (actual instanceof String && prop.containsKey("enum")) {
                assertTrue(prop.getJSONArray("enum").contains(actual),
                        label + "." + field + " value not in schema enum");
            }
        }
    }

    private Map<String, Path> fixturesOnDisk() throws IOException {
        Map<String, Path> byName = new TreeMap<String, Path>();
        try (java.util.stream.Stream<Path> files = Files.list(CONTRACTS_DIR.resolve("fixtures"))) {
            for (Path file : (Iterable<Path>) files::iterator) {
                String name = file.getFileName().toString();
                if (name.endsWith(".json")) {
                    byName.put(name.substring(0, name.length() - 5), file);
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
