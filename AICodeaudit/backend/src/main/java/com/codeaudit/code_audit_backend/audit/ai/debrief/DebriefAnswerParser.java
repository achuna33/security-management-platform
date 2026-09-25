package com.codeaudit.code_audit_backend.audit.ai.debrief;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;

import java.util.ArrayList;
import java.util.List;

/**
 * 11-跨缺陷复盘：复盘 Agent 结构化输出解析（宽松——代码围栏剥离 + 首个合法 JSON 对象）。
 * 契约：{ summary, patterns:[{title,severity,analysis,suggestion,affectedDefectIds}],
 * falsePositiveSuspects:[{defectId,reason}] }——字段缺失容忍降级。
 */
public final class DebriefAnswerParser {

    private DebriefAnswerParser() {
    }

    public static DebriefAnswer parse(String fullAnswer) {
        DebriefAnswer answer = new DebriefAnswer();
        JSONObject root = extractFirstJsonObject(fullAnswer);
        if (root == null) {
            return answer;
        }
        answer.setJsonPresent(true);
        answer.setSummary(text(root.getString("summary")));
        JSONArray patterns = root.getJSONArray("patterns");
        if (patterns != null) {
            for (int i = 0; i < patterns.size(); i++) {
                JSONObject p = patterns.getJSONObject(i);
                if (p == null) {
                    continue;
                }
                DebriefAnswer.DebriefPattern pattern = new DebriefAnswer.DebriefPattern();
                pattern.setTitle(text(p.getString("title")));
                pattern.setSeverity(text(p.getString("severity")));
                pattern.setAnalysis(text(p.getString("analysis")));
                pattern.setSuggestion(text(p.getString("suggestion")));
                List<Long> ids = new ArrayList<Long>();
                JSONArray raw = p.getJSONArray("affectedDefectIds");
                if (raw != null) {
                    for (int j = 0; j < raw.size(); j++) {
                        Object v = raw.get(j);
                        if (v instanceof Number) {
                            ids.add(Long.valueOf(((Number) v).longValue()));
                        } else if (v != null) {
                            try {
                                ids.add(Long.parseLong(String.valueOf(v).trim()));
                            } catch (NumberFormatException ignored) {
                                // 非数字缺陷号忽略
                            }
                        }
                    }
                }
                pattern.setAffectedDefectIds(ids);
                answer.getPatterns().add(pattern);
            }
        }
        JSONArray suspects = root.getJSONArray("falsePositiveSuspects");
        if (suspects != null) {
            for (int i = 0; i < suspects.size(); i++) {
                JSONObject s = suspects.getJSONObject(i);
                if (s == null) {
                    continue;
                }
                DebriefAnswer.FalsePositiveSuspect suspect = new DebriefAnswer.FalsePositiveSuspect();
                Object id = s.get("defectId");
                if (id instanceof Number) {
                    suspect.setDefectId(Long.valueOf(((Number) id).longValue()));
                } else if (id != null) {
                    try {
                        suspect.setDefectId(Long.parseLong(String.valueOf(id).trim()));
                    } catch (NumberFormatException ignored) {
                        continue;
                    }
                } else {
                    continue;
                }
                suspect.setReason(text(s.getString("reason")));
                answer.getFalsePositiveSuspects().add(suspect);
            }
        }
        return answer;
    }

    private static String text(String value) {
        return value == null || value.trim().isEmpty() ? null : value.trim();
    }

    private static JSONObject extractFirstJsonObject(String text) {
        if (text == null) {
            return null;
        }
        String cleaned = text.replace("```json", "").replace("```", "");
        int start = cleaned.indexOf('{');
        int end = cleaned.lastIndexOf('}');
        if (start < 0 || end <= start) {
            return null;
        }
        try {
            return JSON.parseObject(cleaned.substring(start, end + 1));
        } catch (Exception e) {
            return null;
        }
    }
}
