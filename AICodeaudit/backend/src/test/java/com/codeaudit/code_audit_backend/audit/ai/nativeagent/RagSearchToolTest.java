package com.codeaudit.code_audit_backend.audit.ai.nativeagent;

import com.codeaudit.code_audit_backend.audit.ai.rag.RagHit;
import com.codeaudit.code_audit_backend.audit.ai.rag.RagQuery;
import com.codeaudit.code_audit_backend.audit.ai.rag.RagRetriever;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RagSearchToolTest {

    /** 固定返回的假检索器（B5 过滤与格式化单测）。 */
    private static RagRetriever fakeRetriever(final List<RagHit> hits) {
        return new RagRetriever() {
            @Override
            public List<RagHit> retrieve(RagQuery query) {
                return hits;
            }
        };
    }

    private static Map<String, Object> args(Long projectId, String query, String pathGlob, String kind) {
        Map<String, Object> args = new HashMap<String, Object>();
        args.put("projectId", projectId);
        args.put("query", query);
        if (pathGlob != null) {
            args.put("pathGlob", pathGlob);
        }
        if (kind != null) {
            args.put("kind", kind);
        }
        return args;
    }

    @Test
    void pointerFormatIncludesLinesAndSymbols() {
        RagHit hit = new RagHit("src/main/java/AuthInterceptor.java",
                "public class AuthInterceptor {\n    public boolean preHandle() {\n        return true;\n    }\n}",
                0.83d, Integer.valueOf(12), Integer.valueOf(40),
                Arrays.asList("AuthInterceptor", "preHandle"), "code");
        RagSearchTool tool = new RagSearchTool(fakeRetriever(Arrays.asList(hit)));
        String out = tool.execute(args(1L, "interceptor", null, null));
        assertTrue(out.contains("src/main/java/AuthInterceptor.java:12-40"), "指针化定位");
        assertTrue(out.contains("AuthInterceptor,preHandle"), "符号清单");
        assertTrue(out.contains("score=0.83"));
    }

    @Test
    void legacyHitWithoutLinesFallsBackToPlainFormat() {
        RagHit hit = new RagHit("a.java", "old plain text", 0.5d);
        RagSearchTool tool = new RagSearchTool(fakeRetriever(Arrays.asList(hit)));
        String out = tool.execute(args(1L, "q", null, null));
        assertTrue(out.contains("a.java"));
        assertFalse(out.contains("a.java:"), "无行号元数据不得输出伪指针");
    }

    @Test
    void pathGlobFiltersHits() {
        RagHit in = new RagHit("src/main/java/SecurityConfig.java", "auth interceptor", 0.9d,
                Integer.valueOf(1), Integer.valueOf(9), Arrays.asList("SecurityConfig"), "code");
        RagHit out_ = new RagHit("docs/readme.md", "auth mentioned in docs", 0.5d,
                Integer.valueOf(1), Integer.valueOf(3), null, "doc");
        RagSearchTool tool = new RagSearchTool(fakeRetriever(Arrays.asList(out_, in)));
        String out = tool.execute(args(1L, "auth", "**/SecurityConfig*.java", null));
        assertTrue(out.contains("SecurityConfig.java"));
        assertFalse(out.contains("readme.md"));
    }

    @Test
    void kindFilterApplied() {
        RagHit code = new RagHit("A.java", "auth code", 0.9d,
                Integer.valueOf(1), Integer.valueOf(2), null, "code");
        RagHit doc = new RagHit("readme.md", "auth doc", 0.8d,
                Integer.valueOf(1), Integer.valueOf(2), null, "doc");
        RagSearchTool tool = new RagSearchTool(fakeRetriever(Arrays.asList(doc, code)));
        String out = tool.execute(args(1L, "auth", null, "code"));
        assertTrue(out.contains("A.java"));
        assertFalse(out.contains("readme.md"));
    }

    @Test
    void longExcerptTruncated() {
        StringBuilder text = new StringBuilder();
        for (int i = 0; i < 100; i++) {
            text.append("line of code content ").append(i).append('\n');
        }
        RagHit hit = new RagHit("big.java", text.toString(), 0.9d,
                Integer.valueOf(1), Integer.valueOf(100), null, "code");
        String out = new RagSearchTool(fakeRetriever(Arrays.asList(hit)))
                .execute(args(1L, "q", null, null));
        assertTrue(out.length() < 800, "摘录应截断（≤500 字符 + 头部），实际=" + out.length());
    }

    @Test
    void emptyResultReturnsBlank() {
        RagSearchTool tool = new RagSearchTool(fakeRetriever(new ArrayList<RagHit>()));
        assertEquals("", tool.execute(args(1L, "q", null, null)));
    }
}
