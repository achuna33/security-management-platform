package com.codeaudit.code_audit_backend.audit.codeql;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

@Component
@RequiredArgsConstructor
public class CodeQlSarifParser {

    private final ObjectMapper objectMapper;

    public List<CodeQlFinding> parseSarif(Path sarifPath) throws IOException {
        if (sarifPath == null || !Files.exists(sarifPath)) {
            throw new IllegalArgumentException("sarifPath not found: " + sarifPath);
        }

        JsonNode root = objectMapper.readTree(sarifPath.toFile());
        JsonNode runs = root.path("runs");
        if (!runs.isArray() || runs.size() == 0) {
            return Collections.emptyList();
        }

        List<CodeQlFinding> findings = new ArrayList<>();
        JsonNode run0 = runs.get(0);
        JsonNode results = run0.path("results");
        if (!results.isArray()) {
            return Collections.emptyList();
        }

        for (JsonNode r : results) {
            CodeQlFinding f = new CodeQlFinding();
            f.setRuleId(textOrNull(r.get("ruleId")));
            f.setMessage(textOrNull(r.path("message").get("text")));
            f.setLevel(textOrNull(r.get("level")));

            JsonNode locations = r.path("locations");
            if (locations.isArray() && locations.size() > 0) {
                JsonNode loc0 = locations.get(0);
                JsonNode phys = loc0.path("physicalLocation");
                JsonNode art = phys.path("artifactLocation");
                JsonNode region = phys.path("region");

                f.setFileUri(textOrNull(art.get("uri")));
                JsonNode startLine = region.get("startLine");
                if (startLine != null && startLine.isInt()) {
                    f.setStartLine(startLine.asInt());
                } else if (startLine != null && startLine.canConvertToInt()) {
                    f.setStartLine(startLine.asInt());
                }
            }

            // 关键字段缺失时跳过
            if (f.getRuleId() == null || f.getStartLine() == null || f.getFileUri() == null) {
                continue;
            }
            findings.add(f);
        }

        return findings;
    }

    private static String textOrNull(JsonNode n) {
        return (n == null || n.isNull()) ? null : n.asText(null);
    }
}

