package com.codeaudit.code_audit_backend.audit.patrol;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import lombok.extern.slf4j.Slf4j;

import java.util.ArrayList;
import java.util.List;

/**
 * TODO-212/PR-F（TODO-218）：深审迭代 handoff 解析——Ralph 形态（每轮全新上下文 +
 * bounded 结构化 handoff）的解析侧。
 *
 * <p>两形态皆收：①独立 handoff 对象（链未走完轮——模型只输出 handoff）；②终局 verdict
 * 对象内嵌 handoff 键（链已走完，verdict 与 handoff 同发）。非 JSON/无 handoff 语义
 * → null（调用方视为终局或解析失败，走既有 DeepAuditAnswerParser 路径）。</p>
 */
@Slf4j
final class DeepAuditHandoffParser {

    static final String STATUS_COMPLETE = "complete";
    static final String STATUS_CONTINUE = "continue";
    static final String STATUS_BLOCKED = "blocked";

    static final class DeepAuditHandoff {
        final List<String> verifiedLayers = new ArrayList<String>();
        final List<String> unfinishedLayers = new ArrayList<String>();
        final List<String> nextHops = new ArrayList<String>();
        String status;
        boolean hasVerdict;
        String rawJson;
        int roundChars;

        boolean isComplete() {
            return STATUS_COMPLETE.equals(status);
        }

        boolean isBlocked() {
            return STATUS_BLOCKED.equals(status);
        }
    }

    private DeepAuditHandoffParser() {
    }

    static DeepAuditHandoff parse(String answer) {
        if (answer == null || answer.trim().isEmpty()) {
            return null;
        }
        String text = stripFences(answer.trim());
        int start = text.indexOf('{');
        int end = text.lastIndexOf('}');
        if (start < 0 || end <= start) {
            return null;
        }
        JSONObject obj;
        try {
            obj = JSON.parseObject(text.substring(start, end + 1));
        } catch (Exception e) {
            return null;
        }
        if (obj == null) {
            return null;
        }
        JSONObject handoffObj = obj.getJSONObject("handoff");
        if (handoffObj == null && looksLikeHandoff(obj)) {
            handoffObj = obj;
        }
        if (handoffObj == null) {
            return null;
        }
        DeepAuditHandoff handoff = new DeepAuditHandoff();
        handoff.status = normalizeStatus(handoffObj.getString("status"));
        handoff.rawJson = handoffObj.toJSONString();
        handoff.roundChars = answer.length();
        handoff.hasVerdict = obj.containsKey("verdict");
        collect(handoff.verifiedLayers, handoffObj.getJSONArray("verified_layers"));
        collect(handoff.unfinishedLayers, handoffObj.getJSONArray("unfinished_layers"));
        collect(handoff.nextHops, handoffObj.getJSONArray("next_hops"));
        return handoff;
    }

    private static boolean looksLikeHandoff(JSONObject obj) {
        return obj.containsKey("verified_layers") || obj.containsKey("unfinished_layers")
                || (obj.containsKey("next_hops") && obj.containsKey("status"));
    }

    private static String normalizeStatus(String status) {
        if (STATUS_COMPLETE.equalsIgnoreCase(status)) {
            return STATUS_COMPLETE;
        }
        if (STATUS_BLOCKED.equalsIgnoreCase(status)) {
            return STATUS_BLOCKED;
        }
        return STATUS_CONTINUE;
    }

    private static void collect(List<String> target, JSONArray source) {
        if (source == null) {
            return;
        }
        for (int i = 0; i < source.size() && target.size() < 50; i++) {
            String v = source.getString(i);
            if (v != null && !v.trim().isEmpty()) {
                target.add(v.trim());
            }
        }
    }

    private static String stripFences(String text) {
        if (text.startsWith("```")) {
            int firstNewLine = text.indexOf('\n');
            int closing = text.lastIndexOf("```");
            if (firstNewLine > 0 && closing > firstNewLine) {
                return text.substring(firstNewLine + 1, closing);
            }
        }
        return text;
    }
}
