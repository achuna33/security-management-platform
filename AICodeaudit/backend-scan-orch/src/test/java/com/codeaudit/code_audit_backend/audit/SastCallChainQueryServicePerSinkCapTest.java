package com.codeaudit.code_audit_backend.audit;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * T1/TODO-148：per-sink 分桶采样——公共 Sink 反向枚举时单 sink 不得吞掉全部配额，
 * 按 sink 保留最深 N 条根链（输入为 deduplicateAndKeepDeepestRoots 的深度降序输出）。
 */
class SastCallChainQueryServicePerSinkCapTest {

    private static Map<String, Object> node(String logicalId) {
        Map<String, Object> properties = new HashMap<String, Object>();
        properties.put("logicalId", logicalId);
        Map<String, Object> node = new HashMap<String, Object>();
        node.put("properties", properties);
        return node;
    }

    /** relationship a->b（或更长）的行；末位节点即 sink。 */
    private static Map<String, Object> chain(String sinkId, String rootId, String relationship) {
        Map<String, Object> row = new HashMap<String, Object>();
        row.put("relationship", relationship);
        String[] vars = relationship.split("->");
        row.put(vars[0], node(rootId));
        row.put(vars[vars.length - 1], node(sinkId));
        return row;
    }

    @Test
    void capKeepsDeepestNPerSink() {
        List<Map<String, Object>> deduped = new ArrayList<Map<String, Object>>();
        for (int i = 0; i < 5; i++) {
            deduped.add(chain("exec", "root" + i, "a->b"));
        }
        deduped.add(chain("url", "rootX", "a->b"));
        deduped.add(chain("url", "rootY", "a->b"));

        List<Map<String, Object>> capped = SastCallChainQueryService.capPathsPerSink(deduped, 3);

        assertEquals(5, capped.size(), "exec 保留 3 + url 保留 2");
        long execCount = capped.stream()
                .filter(r -> "exec".equals(SastCallChainQueryService.sinkKeyOfRow(r))).count();
        long urlCount = capped.stream()
                .filter(r -> "url".equals(SastCallChainQueryService.sinkKeyOfRow(r))).count();
        assertEquals(3, execCount, "单 sink 截到上限，保序即保最深优先");
        assertEquals(2, urlCount, "不足上限的 sink 原样保留");
    }

    @Test
    void zeroCapDisablesFiltering() {
        List<Map<String, Object>> deduped = Arrays.asList(chain("exec", "r1", "a->b"));
        assertEquals(1, SastCallChainQueryService.capPathsPerSink(deduped, 0).size());
        assertEquals(1, SastCallChainQueryService.capPathsPerSink(deduped, -1).size());
    }

    @Test
    void sinkKeyFallsBackToChainKeyWhenNodeMissing() {
        Map<String, Object> row = new HashMap<String, Object>();
        row.put("relationship", "a");
        assertEquals("", SastCallChainQueryService.sinkKeyOfRow(row),
                "无节点属性的行回退整链键（此处为空）");
    }
}
