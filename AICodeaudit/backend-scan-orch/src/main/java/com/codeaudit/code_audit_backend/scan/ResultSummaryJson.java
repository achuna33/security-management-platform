package com.codeaudit.code_audit_backend.scan;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.JsonGenerator;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.io.IOException;
import java.io.StringWriter;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * {@code audit_tasks.result_summary} 有界摘要：禁止把全量 {@code engineResult} 当摘要存/读。
 */
public final class ResultSummaryJson {

    public static final String ENGINE_RESULT_KEY = "engineResult";
    public static final int MAX_STORAGE_CHARS = 256 * 1024;
    public static final int MAX_PARSE_CHARS = 512 * 1024;
    public static final int MAX_CARD_WARNINGS = 3;

    private static final JsonFactory JSON_FACTORY = new JsonFactory();
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private ResultSummaryJson() {
    }

    public static String sanitizeForStorage(String json) {
        if (json == null || json.isEmpty()) {
            return json;
        }
        try {
            String stripped = stripTopLevelKey(json, ENGINE_RESULT_KEY);
            if (stripped.length() <= MAX_STORAGE_CHARS) {
                return stripped;
            }
            JsonNode root = MAPPER.readTree(stripped);
            if (!(root instanceof ObjectNode)) {
                return compactScalarsJson();
            }
            ObjectNode object = (ObjectNode) root;
            JsonNode componentScan = object.get("componentScan");
            if (componentScan instanceof ObjectNode) {
                ((ObjectNode) componentScan).remove("intelSnapshot");
            }
            trimWarnings(object, 20);
            String compacted = MAPPER.writeValueAsString(object);
            if (compacted.length() <= MAX_STORAGE_CHARS) {
                return compacted;
            }
            return MAPPER.writeValueAsString(toCardNode(object));
        } catch (IOException ex) {
            return "{\"error\":\"Invalid result summary\",\"truncated\":true}";
        }
    }

    public static String toCardJson(String json) {
        if (json == null || json.isEmpty()) {
            return null;
        }
        try {
            String stripped = stripTopLevelKey(json, ENGINE_RESULT_KEY);
            JsonNode root = MAPPER.readTree(stripped);
            if (!(root instanceof ObjectNode)) {
                return null;
            }
            return MAPPER.writeValueAsString(toCardNode((ObjectNode) root));
        } catch (IOException ex) {
            return null;
        }
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> toBoundedMap(ObjectMapper mapper, String json) {
        if (json == null || json.isEmpty()) {
            return null;
        }
        ObjectMapper codec = mapper != null ? mapper : MAPPER;
        try {
            String stripped = stripTopLevelKey(json, ENGINE_RESULT_KEY);
            if (stripped.length() > MAX_PARSE_CHARS) {
                Map<String, Object> card = codec.readValue(toCardJson(stripped), Map.class);
                if (card == null) {
                    card = new LinkedHashMap<String, Object>();
                }
                card.put("truncated", Boolean.TRUE);
                return card;
            }
            Map<String, Object> map = codec.readValue(stripped, Map.class);
            if (map != null) {
                map.remove(ENGINE_RESULT_KEY);
            }
            return map;
        } catch (IOException ex) {
            Map<String, Object> error = new LinkedHashMap<String, Object>();
            error.put("error", "Invalid result summary");
            error.put("truncated", Boolean.TRUE);
            return error;
        }
    }

    public static String stripTopLevelKey(String json, String key) throws IOException {
        if (json == null) {
            return null;
        }
        JsonParser parser = JSON_FACTORY.createParser(json);
        StringWriter out = new StringWriter(Math.min(json.length(), 1 << 16));
        JsonGenerator gen = JSON_FACTORY.createGenerator(out);
        try {
            JsonToken token = parser.nextToken();
            if (token != JsonToken.START_OBJECT) {
                return json;
            }
            gen.writeStartObject();
            while (parser.nextToken() != JsonToken.END_OBJECT) {
                String name = parser.getCurrentName();
                parser.nextToken();
                if (key.equals(name)) {
                    parser.skipChildren();
                    continue;
                }
                gen.writeFieldName(name);
                gen.copyCurrentStructure(parser);
            }
            gen.writeEndObject();
            gen.flush();
            return out.toString();
        } finally {
            parser.close();
            gen.close();
        }
    }

    private static void trimWarnings(ObjectNode object, int max) {
        trimArray(object, "warnings", max);
        JsonNode analysis = object.get("analysis");
        if (analysis instanceof ObjectNode) {
            trimArray((ObjectNode) analysis, "warnings", max);
        }
        JsonNode componentScan = object.get("componentScan");
        if (componentScan instanceof ObjectNode) {
            trimArray((ObjectNode) componentScan, "warnings", max);
        }
    }

    private static void trimArray(ObjectNode object, String field, int max) {
        JsonNode node = object.get(field);
        if (!(node instanceof ArrayNode) || node.size() <= max) {
            return;
        }
        ArrayNode trimmed = MAPPER.createArrayNode();
        for (int i = 0; i < max; i++) {
            trimmed.add(node.get(i));
        }
        object.set(field, trimmed);
    }

    private static ObjectNode toCardNode(ObjectNode root) {
        ObjectNode card = MAPPER.createObjectNode();
        copyIfPresent(root, card, "ruleGroupCount");
        copyIfPresent(root, card, "totalVulnerabilities");
        copyIfPresent(root, card, "persistedVulnerabilities");
        copyIfPresent(root, card, "completeness");
        JsonNode warnings = root.get("warnings");
        if (warnings instanceof ArrayNode) {
            ArrayNode clipped = MAPPER.createArrayNode();
            int limit = Math.min(MAX_CARD_WARNINGS, warnings.size());
            for (int i = 0; i < limit; i++) {
                clipped.add(warnings.get(i));
            }
            card.set("warnings", clipped);
        }
        JsonNode analysis = root.get("analysis");
        if (analysis instanceof ObjectNode) {
            ObjectNode analysisIn = (ObjectNode) analysis;
            ObjectNode analysisOut = MAPPER.createObjectNode();
            copyIfPresent(analysisIn, analysisOut, "requestedEngine");
            copyIfPresent(analysisIn, analysisOut, "effectiveEngine");
            copyIfPresent(analysisIn, analysisOut, "degradedReason");
            JsonNode metrics = analysisIn.get("metrics");
            if (metrics instanceof ObjectNode) {
                ObjectNode metricsIn = (ObjectNode) metrics;
                ObjectNode metricsOut = MAPPER.createObjectNode();
                copyIfPresent(metricsIn, metricsOut, "candidateFindingCount");
                copyIfPresent(metricsIn, metricsOut, "persistedFindingCount");
                // M6.3 三值对账：尝试数（persistedFindingCount）/ 去重后证据行数 / verdict 闸门后漏洞行数
                copyIfPresent(metricsIn, metricsOut, "evidenceRowPersistedCount");
                copyIfPresent(metricsIn, metricsOut, "vulnerabilityRowPersistedCount");
                JsonNode stage = metricsIn.get("stageMetrics");
                if (stage != null && !stage.isNull()) {
                    metricsOut.set("stageMetrics", stage);
                }
                if (metricsOut.size() > 0) {
                    analysisOut.set("metrics", metricsOut);
                }
            }
            if (analysisOut.size() > 0) {
                card.set("analysis", analysisOut);
            }
        }
        JsonNode componentScan = root.get("componentScan");
        if (componentScan instanceof ObjectNode) {
            ObjectNode csIn = (ObjectNode) componentScan;
            ObjectNode csOut = MAPPER.createObjectNode();
            copyIfPresent(csIn, csOut, "status");
            copyIfPresent(csIn, csOut, "totalComponents");
            copyIfPresent(csIn, csOut, "vulnerableComponents");
            copyIfPresent(csIn, csOut, "totalComponentVulns");
            if (csOut.size() > 0) {
                card.set("componentScan", csOut);
            }
        }
        return card;
    }

    private static void copyIfPresent(ObjectNode from, ObjectNode to, String field) {
        JsonNode value = from.get(field);
        if (value != null && !value.isNull()) {
            to.set(field, value);
        }
    }

    private static String compactScalarsJson() {
        ObjectNode card = MAPPER.createObjectNode();
        card.put("truncated", true);
        card.put("error", "result summary exceeded bound");
        try {
            return MAPPER.writeValueAsString(card);
        } catch (IOException ex) {
            return "{\"truncated\":true}";
        }
    }
}
