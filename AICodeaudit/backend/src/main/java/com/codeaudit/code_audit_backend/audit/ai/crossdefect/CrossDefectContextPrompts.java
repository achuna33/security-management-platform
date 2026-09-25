package com.codeaudit.code_audit_backend.audit.ai.crossdefect;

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
