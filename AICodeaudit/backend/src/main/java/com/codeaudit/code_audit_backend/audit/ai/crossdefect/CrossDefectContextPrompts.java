package com.codeaudit.code_audit_backend.audit.ai.crossdefect;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;

import java.util.ArrayList;
import java.util.List;

/**
 * 11-跨缺陷上下文：有界注入的 prompt 段构造（纯函数，可单测）。
 * 两段共用立场——注入的是"参考信息"，指令上明确要求独立复核，避免锚定。
 */
public final class CrossDefectContextPrompts {

    private CrossDefectContextPrompts() {
    }

    /** 同文件既有判定的单条摘要（编排器从项目漏洞列表过滤后构造）。 */
    public static final class SiblingVerdict {
        public final Long defectId;
        public final String vulnType;
        public final String location;
        public final String conclusion;

        public SiblingVerdict(Long defectId, String vulnType, String location, String conclusion) {
            this.defectId = defectId;
            this.vulnType = vulnType;
            this.location = location;
            this.conclusion = conclusion;
        }
    }

    /** 同文件既有判定段（≤maxEntries 条，每条结论 ≤clipLen 字）。无有效条目返回空串。 */
    public static String buildSiblingDigestSection(List<SiblingVerdict> siblings,
                                                   int maxEntries, int clipLen) {
        List<SiblingVerdict> usable = new ArrayList<SiblingVerdict>();
        if (siblings != null) {
            for (SiblingVerdict s : siblings) {
                if (s == null || s.defectId == null || isBlank(s.conclusion)) {
                    continue;
                }
                usable.add(s);
                if (usable.size() >= maxEntries) {
                    break;
                }
            }
        }
        if (usable.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        sb.append("\n\n【同文件既有判定（仅供参照，须独立复核）】\n");
        for (SiblingVerdict s : usable) {
            sb.append("- #").append(s.defectId);
            if (notBlank(s.vulnType)) {
                sb.append(' ').append(clip(s.vulnType, 30));
            }
            if (notBlank(s.location)) {
                sb.append("（").append(clip(s.location, 40)).append("）");
            }
            sb.append("：").append(clip(s.conclusion.trim(), clipLen)).append('\n');
        }
        return sb.toString();
    }

    /** 上轮判定参考段（重审场景）。conclusion 为空返回空串。 */
    public static String buildPriorVerdictSection(String priorConclusion, String priorResultDigest) {
        if (isBlank(priorConclusion)) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        sb.append("\n\n【上一轮审计判定（参考——请独立重新判定，不要默认沿用）】\n");
        sb.append("上轮结论：").append(clip(priorConclusion.trim(), 120)).append('\n');
        if (notBlank(priorResultDigest)) {
            sb.append("上轮理由摘要：").append(clip(priorResultDigest.trim(), 200)).append('\n');
        }
        return sb.toString();
    }

    /**
     * 上轮审计聚合结果 → 自然语言摘要（11 方案：JSON→可读压缩）。
     * 结构：判定码中文释义 + 路径数 + 各路径结论（≤3 条展开，超出折叠为「等 N 条」）。
     * 解析失败回退空白压缩截断（旧行为），总体 ≤240 字。
     */
    public static String buildPriorResultDigest(String aiAuditResultJson) {
        if (isBlank(aiAuditResultJson)) {
            return null;
        }
        try {
            JSONObject root = JSON.parseObject(aiAuditResultJson.trim());
            StringBuilder sb = new StringBuilder();
            String decision = root.getString("decision");
            sb.append(decision != null ? decisionZh(decision) : "判定码未记录");
            Integer pathCount = root.getInteger("pathCount");
            JSONArray paths = root.getJSONArray("pathResults");
            int total = pathCount != null ? pathCount.intValue()
                    : (paths != null ? paths.size() : 0);
            sb.append("；共 ").append(total).append(" 条路径");
            if (paths != null && !paths.isEmpty()) {
                sb.append("：");
                int shown = 0;
                for (int i = 0; i < paths.size() && shown < 3; i++) {
                    JSONObject pr = paths.getJSONObject(i);
                    if (pr == null) {
                        continue;
                    }
                    if (shown > 0) {
                        sb.append("；");
                    }
                    Integer idx = pr.getInteger("pathIndex");
                    sb.append("路径").append(idx != null ? idx.intValue() : (i + 1));
                    String status = pr.getString("status");
                    if (status != null && !status.trim().isEmpty()) {
                        sb.append('[').append(clip(status.trim(), 12)).append(']');
                    }
                    String conclusion = pr.getString("aiAuditConclusion");
                    if (notBlank(conclusion)) {
                        sb.append("→").append(clip(conclusion.trim(), 30));
                    }
                    shown++;
                }
                if (paths.size() > 3) {
                    sb.append("；等 ").append(paths.size()).append(" 条");
                }
            }
            return clip(sb.toString(), 240);
        } catch (Exception e) {
            String compact = aiAuditResultJson.replaceAll("\\s+", " ").trim();
            return clip(compact, 200);
        }
    }

    /** 聚合判定码 → 中文释义（报告等外部消费方复用）。 */
    public static String decisionZhPublic(String decision) {
        return decisionZh(decision);
    }

    /** 聚合判定码 → 中文释义（VulnerabilityAuditPathService 聚合器词表）。 */
    private static String decisionZh(String decision) {
        String key = decision.trim().toUpperCase();
        if ("ALL_PATHS_NOT_VULNERABLE".equals(key)) {
            return "所有路径均判定非漏洞";
        }
        if ("ANY_PATH_VULNERABLE".equals(key)) {
            return "任一路径判定为漏洞";
        }
        if ("PATH_REVIEW_REQUIRED".equals(key)) {
            return "需逐路径人工复核";
        }
        if ("NEEDS_REVIEW".equals(key)) {
            return "需人工复核";
        }
        if ("WAITING_FOR_PATHS".equals(key)) {
            return "路径未全部完成";
        }
        return "判定码 " + decision;
    }

    private static boolean isBlank(String text) {
        return text == null || text.trim().isEmpty();
    }

    private static boolean notBlank(String text) {
        return !isBlank(text);
    }

    private static String clip(String text, int max) {
        if (text == null || text.length() <= max) {
            return text;
        }
        return text.substring(0, max) + "…";
    }
}
