package com.codeaudit.code_audit_backend.audit.ai.skill.chatctx;

import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ChatContextAggregatorTest {

    private static ProjectContextProvider provider(final String key, final String markdown,
                                                   final Map<String, Object> data) {
        return new ProjectContextProvider() {
            @Override
            public String key() {
                return key;
            }

            @Override
            public String description() {
                return "测试域 " + key;
            }

            @Override
            public ProjectContextPiece build(ProjectContextRequest request) {
                if (markdown == null) {
                    throw new IllegalStateException("boom-" + key);
                }
                return ProjectContextPiece.builder()
                        .key(key).sourceLabel("src-" + key)
                        .markdown(markdown).dataMap(data).build();
            }
        };
    }

    private static ChatContextAggregator aggregator(ProjectContextProvider... providers) {
        ChatContextAggregator aggregator = new ChatContextAggregator(
                new ProjectContextProviderRegistry(Arrays.asList(providers)), null);
        ReflectionTestUtils.setField(aggregator, "perPieceMaxChars", 6000);
        ReflectionTestUtils.setField(aggregator, "totalMaxChars", 12000);
        return aggregator;
    }

    @Test
    void aggregatesMultipleDomainsInOrder() {
        ChatContextAggregator aggregator = aggregator(
                provider("dependencies", "dep-data", null),
                provider("source-tree", "tree-data", null));
        ChatContextAggregator.ChatContextBundle bundle =
                aggregator.aggregate(1L, 5L, Arrays.asList("dependencies", "source-tree"));
        assertNotNull(bundle.getMarkdown());
        assertEquals(Arrays.asList("dependencies", "source-tree"), bundle.getDataContexts());
        assertTrue(bundle.getMarkdown().contains("## 项目数据上下文"));
        assertTrue(bundle.getMarkdown().indexOf("### dependencies")
                < bundle.getMarkdown().indexOf("### source-tree"), "按声明顺序");
        assertTrue(bundle.getMarkdown().contains("dep-data") && bundle.getMarkdown().contains("tree-data"));
    }

    @Test
    void unknownKeySkippedAndProviderFailureFailsOpen() {
        ChatContextAggregator aggregator = aggregator(
                provider("ok", "ok-data", null),
                provider("broken", null, null)); // build 抛异常
        ChatContextAggregator.ChatContextBundle bundle =
                aggregator.aggregate(1L, 5L, Arrays.asList("unknown-key", "broken", "ok"));
        assertNotNull(bundle.getMarkdown());
        assertEquals(Collections.singletonList("ok"), bundle.getDataContexts());
        assertTrue(bundle.getMarkdown().contains("ok-data"));
        assertFalse(bundle.getMarkdown().contains("broken"));
    }

    @Test
    void perPieceTruncationApplies() {
        StringBuilder big = new StringBuilder();
        for (int i = 0; i < 1000; i++) {
            big.append("0123456789");
        }
        ChatContextAggregator aggregator = aggregator(provider("big", big.toString(), null));
        ReflectionTestUtils.setField(aggregator, "perPieceMaxChars", 500);
        ChatContextAggregator.ChatContextBundle bundle = aggregator.aggregate(1L, null, Collections.singletonList("big"));
        assertNotNull(bundle.getMarkdown());
        assertTrue(bundle.getMarkdown().contains("数据被截断"), "应带截断尾注");
        assertTrue(bundle.getMarkdown().length() < big.length() + 500);
    }

    @Test
    void totalBudgetCapsAcrossPieces() {
        ChatContextAggregator aggregator = aggregator(
                provider("a", repeat('a', 9000), null),
                provider("b", repeat('b', 9000), null));
        ReflectionTestUtils.setField(aggregator, "totalMaxChars", 10000);
        ChatContextAggregator.ChatContextBundle bundle = aggregator.aggregate(1L, null, Arrays.asList("a", "b"));
        assertNotNull(bundle.getMarkdown());
        assertTrue(bundle.getMarkdown().length() <= 10100, "总预算 + 尾注容差: " + bundle.getMarkdown().length());
        assertTrue(bundle.getMarkdown().contains("a"));
        // b 被预算挤出（或部分注入），至少不超预算
    }

    @Test
    void emptyKeysOrNoOutputReturnsNullMarkdown() {
        ChatContextAggregator aggregator = aggregator(provider("ok", "ok-data", null));
        assertNull(aggregator.aggregate(1L, null, Collections.<String>emptyList()).getMarkdown());
        assertNull(aggregator.aggregate(null, null, Collections.singletonList("ok")).getMarkdown());
        assertNull(aggregator.aggregate(1L, null, Collections.singletonList("broken-unknown")).getMarkdown());
    }

    @Test
    void contextDataMergedForScriptChannel() {
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("total", 3);
        ChatContextAggregator aggregator = aggregator(provider("dependencies", "md", data));
        ChatContextAggregator.ChatContextBundle bundle =
                aggregator.aggregate(1L, null, Collections.singletonList("dependencies"));
        assertTrue(bundle.getContextData().containsKey("dependencies"));
        assertEquals(data, bundle.getContextData().get("dependencies"));
    }

    @Test
    void duplicateProviderKeyRejected() {
        assertThrows(IllegalStateException.class, () ->
                new ProjectContextProviderRegistry(Arrays.asList(
                        provider("dup", "a", null), provider("dup", "b", null))));
    }

    private static String repeat(char ch, int count) {
        char[] chars = new char[count];
        java.util.Arrays.fill(chars, ch);
        return new String(chars);
    }
}
