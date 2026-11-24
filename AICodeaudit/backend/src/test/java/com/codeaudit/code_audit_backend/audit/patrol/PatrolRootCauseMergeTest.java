package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.audit.ai.EntryPatrolAnswerParser;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-230 / W6：控制面根因归并的纯判定。背景：同一控制面根因（如令牌校验对 ver=1 跳过摘要比对）
 * 被写到 35 个入口行上——每条都只是「某入口依赖这个控制」，既淹没入口自身的发现，也让台账重复计数。
 */
class PatrolRootCauseMergeTest {

    private static EntryPatrolAnswerParser.DefectComponent component(String layer) {
        EntryPatrolAnswerParser.Parsed parsed = EntryPatrolAnswerParser.parse(
                "{\"verdict\":\"存在漏洞\",\"defect_components\":[{\"title\":\"t\",\"code_ref\":\"A.java:1\","
                        + (layer != null ? "\"layer\":\"" + layer + "\"," : "") + "\"why\":\"w\"}]}");
        return parsed.getComponents().get(0);
    }

    @Test
    void defectComponentCarriesItsLayerFromTheAnswer() {
        assertEquals("control", component("control").getLayer());
        assertEquals("entry", component("Entry").getLayer());
        assertEquals("", component(null).getLayer(), "老答案未标注层级");
        assertEquals("", component("something-else").getLayer(), "未知取值按未标注处理");
    }

    @Test
    void controlOnlyMeansEveryComponentIsTaggedControl() {
        assertTrue(PatrolRootCauseMerge.isControlOnly(Arrays.asList(component("control"), component("control"))));
        assertFalse(PatrolRootCauseMerge.isControlOnly(Arrays.asList(component("control"), component("entry"))),
                "含入口级组件 → 是入口发现，控制面只是放大因素");
        assertFalse(PatrolRootCauseMerge.isControlOnly(Arrays.asList(component("control"), component(null))),
                "有组件未标注层级 → 不归并（不猜测）");
        assertFalse(PatrolRootCauseMerge.isControlOnly(Collections.<EntryPatrolAnswerParser.DefectComponent>emptyList()));
        assertFalse(PatrolRootCauseMerge.isControlOnly(null));
    }

    @Test
    void controlAnchorIsTheControlFileRegardlessOfCitedLine() {
        assertEquals("TokenKit.java", PatrolRootCauseMerge.controlAnchor("TokenKit.java:82"));
        assertEquals("TokenKit.java", PatrolRootCauseMerge.controlAnchor("src/main/java/com/acme/mall/auth/TokenKit.java:84"),
                "同一控制文件不同行号 → 同一锚点");
        assertEquals("SecurityConfig.java", PatrolRootCauseMerge.controlAnchor("SecurityConfig.java"));
    }

    @Test
    void affectedEntriesUnionKeepsOrderAndDeduplicatesByLogicalId() {
        Map<String, Object> first = new LinkedHashMap<String, Object>();
        first.put("logicalId", "Orders.java#close#1");
        Map<String, Object> second = new LinkedHashMap<String, Object>();
        second.put("logicalId", "Cart.java#list#2");
        Map<String, Object> again = new LinkedHashMap<String, Object>();
        again.put("logicalId", "Orders.java#close#1");

        List<Map<String, Object>> union = PatrolRootCauseMerge.unionAffected(
                new ArrayList<Map<String, Object>>(Arrays.asList(first, second)), again);

        assertEquals(Arrays.asList("Orders.java#close#1", "Cart.java#list#2"), logicalIds(union));
        assertTrue(PatrolRootCauseMerge.unionAffected(null, first).size() == 1);
    }

    private static List<String> logicalIds(List<Map<String, Object>> entries) {
        List<String> ids = new ArrayList<String>();
        for (Map<String, Object> entry : entries) {
            ids.add(String.valueOf(entry.get("logicalId")));
        }
        return ids;
    }
}
