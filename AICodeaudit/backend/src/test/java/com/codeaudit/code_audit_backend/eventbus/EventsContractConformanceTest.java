package com.codeaudit.code_audit_backend.eventbus;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Map;
import java.util.TreeMap;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Assumptions;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.common.event.AuditEvents;
import com.codeaudit.common.event.EventEnvelope;

/**
 * 事件契约一致性对拍（微服务改造 M0，沿用 worker-v1 的 golden fixtures 治理模式）：
 * contracts/events 下的 fixtures 是 wire 格式唯一事实源，
 * Java 端（backend-common EventEnvelope + fastjson2 序列化）必须与之对齐。
 */
class EventsContractConformanceTest {

    /** surefire 工作目录 = backend/，contracts 在仓库根。 */
    private static final Path CONTRACTS_DIR = Paths.get("..", "contracts", "events");

    @Test
    void fixtureSetShouldMatchAuditEventsConstants() throws IOException {
        Assumptions.assumeTrue(Files.isDirectory(CONTRACTS_DIR), "contracts/events not available");
        Map<String, Path> fixtures = fixturesByName();
        assertEquals(new TreeMap<String, Path>(fixtures).keySet(),
                new TreeMap<String, Object>(new java.util.HashMap<String, Object>() {
                    {
                        for (String name : AuditEvents.all()) {
                            put(name, new Object());
                        }
                    }
                }).keySet(), "fixtures 与 AuditEvents 常量必须一一对应");
    }

    @Test
    void everyFixtureEnvelopeShouldParseAndValidate() throws IOException {
        Assumptions.assumeTrue(Files.isDirectory(CONTRACTS_DIR), "contracts/events not available");
        for (Map.Entry<String, Path> entry : fixturesByName().entrySet()) {
            JSONObject wire = JSON.parseObject(new String(Files.readAllBytes(entry.getValue()),
                    StandardCharsets.UTF_8));
            JSONObject envelopeNode = wire.getJSONObject("envelope");
            assertNotNull(envelopeNode, entry.getKey() + " must wrap payload in envelope");

            EventEnvelope envelope = envelopeNode.toJavaObject(EventEnvelope.class);
            envelope.validate();
            assertEquals(entry.getKey(), envelope.getEventType(), "fixture filename must match eventType");
            assertNotNull(envelope.getEventId());
            assertNotNull(envelope.getOccurredAt());
        }
    }

    @Test
    void javaSerializedFieldNamesShouldMatchFixtureWireFormat() throws IOException {
        Assumptions.assumeTrue(Files.isDirectory(CONTRACTS_DIR), "contracts/events not available");
        // Java 端序列化（toRecord 的 wire 格式）字段名必须与 fixture 信封字段名一致
        java.util.Set<String> javaFields = new java.util.TreeSet<String>();
        for (String field : new String[] {"eventId", "eventType", "occurredAt", "producer", "partitionKey",
                "traceId", "payloadSchemaVersion", "payload"}) {
            javaFields.add(field);
        }
        for (Map.Entry<String, Path> entry : fixturesByName().entrySet()) {
            JSONObject wire = JSON.parseObject(new String(Files.readAllBytes(entry.getValue()),
                    StandardCharsets.UTF_8));
            JSONObject envelopeNode = wire.getJSONObject("envelope");
            for (String wireField : envelopeNode.keySet()) {
                assertTrue(javaFields.contains(wireField),
                        entry.getKey() + ": unknown wire field '" + wireField + "' (Java EventEnvelope missing it?)");
            }
            // 必填字段都在 wire 上
            for (String required : new String[] {"eventId", "eventType", "occurredAt", "producer",
                    "payloadSchemaVersion", "payload"}) {
                assertTrue(envelopeNode.containsKey(required),
                        entry.getKey() + ": required field '" + required + "' missing on wire");
            }
        }
    }

    @Test
    void everyFixturePayloadShouldSatisfySchemaRequiredFields() throws IOException {
        Assumptions.assumeTrue(Files.isDirectory(CONTRACTS_DIR), "contracts/events not available");
        for (Map.Entry<String, Path> entry : fixturesByName().entrySet()) {
            Path schemaPath = CONTRACTS_DIR.resolve("schema").resolve(entry.getKey() + ".schema.json");
            assertTrue(Files.isRegularFile(schemaPath), "missing schema for " + entry.getKey());
            JSONObject schema = JSON.parseObject(new String(Files.readAllBytes(schemaPath), StandardCharsets.UTF_8));
            JSONObject payload = JSON.parseObject(new String(Files.readAllBytes(entry.getValue()),
                    StandardCharsets.UTF_8)).getJSONObject("envelope").getJSONObject("payload");
            for (Object required : schema.getJSONArray("required")) {
                assertTrue(payload.containsKey(String.valueOf(required)),
                        entry.getKey() + ": fixture payload missing required field '" + required + "'");
            }
        }
    }

    private Map<String, Path> fixturesByName() throws IOException {
        Map<String, Path> byName = new TreeMap<String, Path>();
        Path dir = CONTRACTS_DIR.resolve("fixtures");
        try (java.util.stream.Stream<Path> files = Files.list(dir)) {
            for (Path file : (Iterable<Path>) files::iterator) {
                String name = file.getFileName().toString();
                if (name.endsWith(".json")) {
                    byName.put(name.substring(0, name.length() - ".json".length()), file);
                }
            }
        }
        return byName;
    }
}
