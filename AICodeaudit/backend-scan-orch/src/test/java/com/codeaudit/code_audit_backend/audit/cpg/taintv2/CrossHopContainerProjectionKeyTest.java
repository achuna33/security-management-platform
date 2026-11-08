package com.codeaudit.code_audit_backend.audit.cpg.taintv2;

import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-209/J1 步骤 2：跨跳状态容器投影字段 + memo 键正确性（设计稿 §5——不同投影不得同键）。
 */
class CrossHopContainerProjectionKeyTest {

    @Test
    void projectionsParticipateInMemoKey() throws Exception {
        Set<Integer> indices = new LinkedHashSet<Integer>();
        indices.add(1);
        Map<Integer, String> names = new HashMap<Integer, String>();
        names.put(1, "m");

        Map<Integer, Map<String, Boolean>> withEvil = new HashMap<Integer, Map<String, Boolean>>();
        Map<String, Boolean> view1 = new HashMap<String, Boolean>();
        view1.put("evil", Boolean.TRUE);
        view1.put("safe", Boolean.FALSE);
        withEvil.put(1, view1);

        Map<Integer, Map<String, Boolean>> onlySafe = new HashMap<Integer, Map<String, Boolean>>();
        Map<String, Boolean> view2 = new HashMap<String, Boolean>();
        view2.put("safe", Boolean.TRUE);
        onlySafe.put(1, view2);

        CrossHopTaintState a = CrossHopTaintState.fromHopResult(indices, names, null, withEvil);
        CrossHopTaintState b = CrossHopTaintState.fromHopResult(indices, names, null, onlySafe);
        CrossHopTaintState none = CrossHopTaintState.fromHopResult(indices, names, null, null);

        String keyA = key(a);
        String keyB = key(b);
        String keyNone = key(none);
        assertNotEquals(keyA, keyB, "不同键位视图必须不同 memo 键（防缓存串台）");
        assertNotEquals(keyA, keyNone, "有投影与无投影必须不同键");
        assertTrue(keyA.contains("evil"), "投影内容进键: " + keyA);
    }

    @Test
    void isEmptyCoversProjections() throws Exception {
        Set<Integer> indices = new LinkedHashSet<Integer>();
        Map<Integer, String> names = new HashMap<Integer, String>();
        Map<Integer, Map<String, Boolean>> projections = new HashMap<Integer, Map<String, Boolean>>();
        Map<String, Boolean> view = new HashMap<String, Boolean>();
        view.put("k", Boolean.TRUE);
        projections.put(0, view);
        CrossHopTaintState state = CrossHopTaintState.fromHopResult(indices, names, null, projections);
        assertEquals(false, state.isEmpty(), "仅投影非空时 isEmpty 应为 false（语义完备）");
        assertTrue(CrossHopTaintState.fromHopResult(indices, names, null, null).isEmpty());
    }

    private static String key(CrossHopTaintState state) throws Exception {
        java.lang.reflect.Method m = StainTrackingEngineV2.class
                .getDeclaredMethod("crossHopKey", CrossHopTaintState.class);
        m.setAccessible(true);
        return (String) m.invoke(null, state);
    }
}
