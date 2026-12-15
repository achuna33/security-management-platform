package com.codeaudit.code_audit_backend.audit.knowledge;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;

/**
 * 知识蒸馏结构化输出解析（宽松——代码围栏剥离 + 首个合法 JSON 对象），照
 * DebriefAnswerParser 的容错口径：字段缺失容忍降级，绝不抛异常。
 */
public final class KnowledgeDistillAnswerParser {

    private KnowledgeDistillAnswerParser() {
    }

    public static KnowledgeDistillAnswer parse(String fullAnswer) {
        KnowledgeDistillAnswer answer = new KnowledgeDistillAnswer();
        JSONObject root = extractFirstJsonObject(fullAnswer);
        if (root == null) {
            return answer;
        }
        answer.setJsonPresent(true);
        JSONArray facts = root.getJSONArray("facts");
        if (facts == null) {
            return answer;
        }
        for (int i = 0; i < facts.size(); i++) {
            JSONObject f = facts.getJSONObject(i);
            if (f == null) {
                continue;
            }
            KnowledgeDistillAnswer.DistillFact fact = new KnowledgeDistillAnswer.DistillFact();
            fact.setKind(text(f.getString("kind")));
            fact.setTitle(text(f.getString("title")));
            fact.setContent(text(f.getString("content")));
            fact.setConfidence(f.getDouble("confidence"));
            // 模型可能把 id 写成 "#12" 这样的文本：取出其中的数字，认不出就当没标
            Object updateOf = f.get("updateOf");
            String digits = updateOf == null ? "" : String.valueOf(updateOf).replaceAll("[^0-9]", "");
            if (!digits.isEmpty()) {
                try {
                    fact.setUpdateOf(Long.valueOf(digits));
                } catch (NumberFormatException ignored) {
                    // 超出 long 范围：当没标
                }
            }
            JSONArray evidence = f.getJSONArray("evidence");
            if (evidence != null) {
                for (int j = 0; j < evidence.size(); j++) {
                    JSONObject e = evidence.getJSONObject(j);
                    if (e == null) {
                        continue;
                    }
                    KnowledgeDistillAnswer.EvidenceRef ref = new KnowledgeDistillAnswer.EvidenceRef();
                    ref.setFile(text(e.getString("file")));
                    Object line = e.get("line");
                    if (line instanceof Number) {
                        ref.setLine(Integer.valueOf(((Number) line).intValue()));
                    } else if (line != null) {
                        try {
                            ref.setLine(Integer.parseInt(String.valueOf(line).trim()));
                        } catch (NumberFormatException ignored) {
                            // 行号非数字忽略
                        }
                    }
                    ref.setQuote(text(e.getString("quote")));
                    if (ref.getFile() != null) {
                        fact.getEvidence().add(ref);
                    }
                }
            }
            answer.getFacts().add(fact);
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
