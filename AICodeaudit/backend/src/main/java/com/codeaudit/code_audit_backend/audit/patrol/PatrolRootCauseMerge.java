package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.audit.ai.EntryPatrolAnswerParser;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 控制面根因归并的纯判定（TODO-230 / W6；开关 {@code ai.audit.entry-patrol.root-cause-merge-enabled}）。
 *
 * <p>背景：同一控制面根因（如令牌校验对 ver=1 令牌跳过摘要比对）被写到 35 个入口行上——
 * 每条都只是「某入口依赖这个控制」。归并后：全部组件都标注为控制面的入口，挂到一条
 * 「根因发现」（锚在控制面文件 + 类别）并记受影响入口；含入口级组件的入口仍落入口发现。</p>
 */
final class PatrolRootCauseMerge {

    /** 根因发现的规则码（与入口发现 {@code entry-patrol-<类别>} 区分；也是指纹的稳定组成部分）。 */
    static final String ROOT_RULE_CODE = "entry-patrol-root";
    /** 根因发现的位置锚：控制面文件 + 固定方法锚（同一控制文件不同行号归同一锚点）。 */
    static final String ROOT_METHOD_ANCHOR = "(控制面根因)";

    private PatrolRootCauseMerge() {
    }

    /** 组件非空且全部标注为 control 才归并；有未标注或入口级组件一律不归并（不猜测）。 */
    static boolean isControlOnly(List<EntryPatrolAnswerParser.DefectComponent> components) {
        if (components == null || components.isEmpty()) {
            return false;
        }
        for (EntryPatrolAnswerParser.DefectComponent component : components) {
            if (component == null || !"control".equals(component.getLayer())) {
                return false;
            }
        }
        return true;
    }

    /** 控制面锚点：code_ref 的文件名部分（"src/x/TokenKit.java:82" → "TokenKit.java"）。 */
    static String controlAnchor(String codeRef) {
        if (codeRef == null || codeRef.trim().isEmpty()) {
            return "(未知控制面)";
        }
        String ref = codeRef.trim().replace('\\', '/');
        int slash = ref.lastIndexOf('/');
        String base = slash >= 0 ? ref.substring(slash + 1) : ref;
        int colon = base.lastIndexOf(':');
        return colon > 0 ? base.substring(0, colon) : base;
    }

    /** 受影响入口并集：按 logicalId 保序去重（previous 可为 null）。 */
    static List<Map<String, Object>> unionAffected(List<Map<String, Object>> previous, Map<String, Object> current) {
        List<Map<String, Object>> out = new ArrayList<Map<String, Object>>();
        Map<String, Boolean> seen = new LinkedHashMap<String, Boolean>();
        if (previous != null) {
            for (Map<String, Object> entry : previous) {
                String key = String.valueOf(entry.get("logicalId"));
                if (entry.get("logicalId") != null && !seen.containsKey(key)) {
                    seen.put(key, Boolean.TRUE);
                    out.add(entry);
                }
            }
        }
        if (current != null && current.get("logicalId") != null
                && !seen.containsKey(String.valueOf(current.get("logicalId")))) {
            out.add(current);
        }
        return out;
    }
}
