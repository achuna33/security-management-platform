package com.codeaudit.code_audit_backend.audit.cpg.taintv2;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 调研 §10-3:跨语言 source 分类契约(contracts/source-taxonomy-v1)一致性闸门——
 * Java {@link SourceClassifier} 是契约的权威实现,枚举名/basePercent/全参污点语义
 * 任一漂移即失败(契约变更必须双侧同步:taxonomy.json + SourceClassifier)。
 */
class SourceTaxonomyContractTest {

    @Test
    void javaSourceKindMatchesContract() throws Exception {
        Path contract = Paths.get("..", "contracts", "source-taxonomy-v1", "taxonomy.json");
        assertTrue(Files.exists(contract), "契约文件缺失: " + contract.toAbsolutePath());
        JsonNode kinds = new ObjectMapper().readTree(contract.toFile()).path("kinds");
        assertTrue(kinds.isArray() && kinds.size() > 0, "契约 kinds 数组为空");

        Map<String, JsonNode> byName = new HashMap<String, JsonNode>();
        for (JsonNode kind : kinds) {
            byName.put(kind.path("name").asText(), kind);
        }
        EnumSet<SourceClassifier.SourceKind> enumKinds = EnumSet.allOf(SourceClassifier.SourceKind.class);
        assertEquals(enumKinds.size(), byName.size(), "契约档数应与枚举一致(增删档位须双侧同步)");
        for (SourceClassifier.SourceKind kind : enumKinds) {
            JsonNode node = byName.get(kind.name());
            assertNotNull(node, "契约缺少档位: " + kind.name());
            assertEquals(kind.getBasePercent(), node.path("basePercent").asDouble(), 0.0001,
                    kind.name() + " basePercent 与契约漂移");
            assertEquals(SourceClassifier.allowsAllParameterTaint(kind),
                    node.path("allParameterTaint").asBoolean(),
                    kind.name() + " 全参污点语义与契约漂移");
        }
    }
}
