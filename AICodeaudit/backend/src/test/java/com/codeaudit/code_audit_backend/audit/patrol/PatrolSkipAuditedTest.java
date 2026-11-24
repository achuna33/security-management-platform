package com.codeaudit.code_audit_backend.audit.patrol;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-229 / W5（INV-P10）：同制品指纹下，已终态入口再次自动巡检时不调用模型。
 *
 * <p>背景：{@code resumeSkipLogicalIds} 恒返回空集——7 次重扫各触发一轮全量巡检，8 轮合计约
 * 2,859 万 token，结论还跨轮闪烁。跳过条件：上次已终态（确认 / 否决）且入口指纹未变；
 * 复核、失败、缓审、结论不可解析的入口一律重审。</p>
 */
class PatrolSkipAuditedTest {

    @Test
    void 入口指纹由源码内容与参数画像决定() {
        String baseline = PatrolSkipAudited.fingerprint("Orders.java#close#1", "class Orders { void close() {} }", "{\"p\":1}");
        assertEquals(baseline, PatrolSkipAudited.fingerprint("Orders.java#close#1", "class Orders { void close() {} }", "{\"p\":1}"),
                "内容与画像都不变 → 指纹不变");
        assertNotEquals(baseline, PatrolSkipAudited.fingerprint("Orders.java#close#1",
                "class Orders { void close() { check(); } }", "{\"p\":1}"), "入口源码变了 → 重审");
        assertNotEquals(baseline, PatrolSkipAudited.fingerprint("Orders.java#close#1",
                "class Orders { void close() {} }", "{\"p\":2}"), "参数画像变了 → 重审");
        assertNotEquals(baseline, PatrolSkipAudited.fingerprint("Orders.java#ship#2",
                "class Orders { void close() {} }", "{\"p\":1}"), "不同入口互不影响");
    }

    @Test
    void 同指纹下只跳过上次已终态且未变的入口() {
        Map<String, String> previous = new HashMap<String, String>();
        Map<String, String> current = new HashMap<String, String>();
        for (String id : Arrays.asList("A", "B", "C", "D")) {
            previous.put(id, "h(" + id + ")");
            current.put(id, "h(" + id + ")");
        }
        current.put("B", "h(B) changed");           // B 的入口文件变了
        current.put("E", "h(E)");                    // E 是新入口
        Set<String> terminal = new HashSet<String>(Arrays.asList("A", "B"));

        Set<String> skip = PatrolSkipAudited.decide(previous, current, terminal);

        assertEquals(Collections.singleton("A"), skip,
                "A 已终态且未变 → 跳过；B 已终态但变了 → 重审；C 未终态 → 重审");
    }

    @Test
    void 上一批次没有指纹记录时不跳过任何入口() {
        assertTrue(PatrolSkipAudited.decide(null, Collections.singletonMap("A", "h(A)"),
                Collections.singleton("A")).isEmpty(), "旧批次无指纹记录——不猜测，全部重审");
        assertTrue(PatrolSkipAudited.decide(Collections.<String, String>emptyMap(),
                Collections.singletonMap("A", "h(A)"), Collections.singleton("A")).isEmpty());
    }
}
