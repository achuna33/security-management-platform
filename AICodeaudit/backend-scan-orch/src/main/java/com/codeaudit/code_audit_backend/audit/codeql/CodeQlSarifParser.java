package com.codeaudit.code_audit_backend.audit.codeql;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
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

/**
 * SARIF 解析（内存优化阶段 2 / 方案 §2.7：流式化）。
 *
 * <p>原实现 {@code objectMapper.readTree(file)} 会把整份 SARIF 物化成 JsonNode 树。
 * CodeQL 在大项目上产出的 SARIF 常达数百 MB，而 JsonNode 树的堆占用通常是 JSON 文本的
 * 2~5 倍（每个标量都是一个对象，字段名字符串大量重复），是明确的 OOM 点。
 *
 * <p>改为 Jackson 流式 API：只把 {@code runs[0].results[]} 的<b>单个元素</b>物化成小子树，
 * 提取所需字段后立即丢弃。堆占用由「单条 result 大小」决定，与 SARIF 总体积解耦。
 *
 * <p><b>语义与原实现完全一致</b>：仅处理 {@code runs[0]}；{@code runs} 缺失/非数组/为空、
 * 或 {@code results} 非数组时返回空列表；字段提取与「关键字段缺失则跳过」的判定逐行保持不变。
 */
@Component
@RequiredArgsConstructor
public class CodeQlSarifParser {

    private final ObjectMapper objectMapper;

    public List<CodeQlFinding> parseSarif(Path sarifPath) throws IOException {
        if (sarifPath == null || !Files.exists(sarifPath)) {
            throw new IllegalArgumentException("sarifPath not found: " + sarifPath);
        }

        try (JsonParser parser = objectMapper.getFactory().createParser(sarifPath.toFile())) {
            if (parser.nextToken() != JsonToken.START_OBJECT) {
                return Collections.emptyList();
            }
            // 顶层对象：找到 "runs"
            while (parser.nextToken() != JsonToken.END_OBJECT) {
                String field = parser.currentName();
                parser.nextToken(); // 定位到值
                if (!"runs".equals(field)) {
                    parser.skipChildren();
                    continue;
                }
                if (parser.currentToken() != JsonToken.START_ARRAY) {
                    return Collections.emptyList();
                }
                // 只取 runs[0]，与原 runs.get(0) 一致
                if (parser.nextToken() != JsonToken.START_OBJECT) {
                    // 空数组或首元素非对象
                    return Collections.emptyList();
                }
                return parseRunResults(parser);
            }
            return Collections.emptyList();
        }
    }

    /** 解析器已定位在 {@code runs[0]} 的 START_OBJECT 上。 */
    private List<CodeQlFinding> parseRunResults(JsonParser parser) throws IOException {
        while (parser.nextToken() != JsonToken.END_OBJECT) {
            String field = parser.currentName();
            parser.nextToken(); // 定位到值
            if (!"results".equals(field)) {
                parser.skipChildren();
                continue;
            }
            if (parser.currentToken() != JsonToken.START_ARRAY) {
                return Collections.emptyList();
            }
            List<CodeQlFinding> findings = new ArrayList<>();
            // 逐条物化单个 result 子树，提取后即可回收
            while (parser.nextToken() == JsonToken.START_OBJECT) {
                JsonNode r = objectMapper.readTree(parser);
                CodeQlFinding f = toFinding(r);
                if (f != null) {
                    findings.add(f);
                }
            }
            return findings;
        }
        return Collections.emptyList();
    }

    /** 字段提取逻辑逐行取自原实现；关键字段缺失返回 null 表示跳过。 */
    private static CodeQlFinding toFinding(JsonNode r) {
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
            return null;
        }
        return f;
    }

    private static String textOrNull(JsonNode n) {
        return (n == null || n.isNull()) ? null : n.asText(null);
    }
}
