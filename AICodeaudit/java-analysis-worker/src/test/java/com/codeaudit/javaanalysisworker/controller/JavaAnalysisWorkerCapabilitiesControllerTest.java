package com.codeaudit.javaanalysisworker.controller;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 不启 Spring 上下文：直接对拍 capabilities 响应与契约 fixture。
 */
class JavaAnalysisWorkerCapabilitiesControllerTest {

    private final ObjectMapper objectMapper = new ObjectMapper();

    @Test
    void capabilitiesMatchesFixture() throws Exception {
        JavaAnalysisWorkerCapabilitiesController controller =
                new JavaAnalysisWorkerCapabilitiesController();
        ResponseEntity<Map<String, Object>> response = controller.capabilities();
        assertNotNull(response.getBody());

        JsonNode actual = objectMapper.valueToTree(response.getBody());
        Path fixture = Paths.get(System.getProperty("user.dir"),
                "..", "contracts", "worker-v1", "fixtures", "capabilities-java.json").normalize();
        assertTrue(Files.isRegularFile(fixture), "missing fixture: " + fixture);
        JsonNode expected = objectMapper.readTree(
                Files.readString(fixture, StandardCharsets.UTF_8));
        assertEquals(expected, actual);
    }
}
