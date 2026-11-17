package com.codeaudit.code_audit_backend.audit.knowledge;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;

/**
 * 知识内容守门（工作流 C/D）：项目知识会被注入后续审计的 prompt，按 AGENTS.md
 * 提示词纪律，只允许「是什么/在哪」的架构描述性表述——任何评价性/倾向性用语
 * （疑似、存在漏洞、薄弱、完备……）都会把偏见传导给下一个缺陷的裁决，命中即拒收。
 *
 * <p>确定性代码实现，不经过 LLM；同一份黑名单既是运行时守门，也是新增文案的评审清单。</p>
 */
public final class KnowledgeContentGuard {

    /** 评价性/倾向性标记词：知识正文与标题命中任一即拒收。 */
    private static final String[] EVALUATIVE_MARKERS = {
            "漏洞", "疑似", "可能存在", "薄弱", "完备", "不安全", "高危", "严重",
            "风险", "建议", "应当", "必须", "急需", "危险", "堪忧", "绕过可能", "可被利用"
    };

    private KnowledgeContentGuard() {
    }

    /** 标题/正文是否含评价性用语（true=拒收）。 */
    public static boolean containsEvaluativeLanguage(String text) {
        if (text == null || text.isEmpty()) {
            return false;
        }
        for (String marker : EVALUATIVE_MARKERS) {
            if (text.contains(marker)) {
                return true;
            }
        }
        return false;
    }

    /**
     * 证据引用有效性（AGENT_DISTILL 必须带证据）：JSON 数组非空且每条含非空 file。
     * 约定格式：[{"file":"src/...java","line":12,"quote":"..."}]
     */
    public static boolean hasValidEvidence(String evidenceRefsJson) {
        if (evidenceRefsJson == null || evidenceRefsJson.trim().isEmpty()) {
            return false;
        }
        try {
            JSONArray array = JSON.parseArray(evidenceRefsJson);
            if (array == null || array.isEmpty()) {
                return false;
            }
            for (int i = 0; i < array.size(); i++) {
                JSONObject item = array.getJSONObject(i);
                if (item == null || item.getString("file") == null
                        || item.getString("file").trim().isEmpty()) {
                    return false;
                }
            }
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    /** 长度裁剪（超长加省略号）——沿用 PatrolMemory 的有界纪律。 */
    public static String clip(String text, int max) {
        if (text == null || text.length() <= max) {
            return text;
        }
        return text.substring(0, max) + "…";
    }
}
