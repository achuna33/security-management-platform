package com.codeaudit.code_audit_backend.audit.ai.chaincontract;

/**
 * S2/TODO-070 PR-2：CHAIN_SUPERSET_VIOLATION 机器可读标记——追加进 aiAuditResult 落库文本
 * （HTML 注释形态：markdown 渲染不可见、机器可 grep），幂等（不重复追加）。
 * 「落到 finding 状态」的务实载体：不改 DTO schema、不动 aiAuditConclusion 结论语义。
 */
public final class ChainContractMarker {

    public static final String VIOLATION_MARKER_PREFIX = "<!--CHAIN_CONTRACT:CHAIN_SUPERSET_VIOLATION";

    private ChainContractMarker() {
    }

    public static String appendMarker(String answerText, ChainSupersetVerifier.Violations violations) {
        if (violations == null || violations.isEmpty()) {
            return answerText;
        }
        if (answerText != null && answerText.contains(VIOLATION_MARKER_PREFIX)) {
            return answerText; // 幂等
        }
        String marker = VIOLATION_MARKER_PREFIX
                + " missing=" + violations.missingChainIds.size()
                + " refutedNoEvidence=" + violations.refutedWithoutEvidence.size()
                + " malformed=" + violations.malformedChainIds.size()
                + " unknownVerdict=" + violations.unknownVerdicts.size()
                + "-->";
        return answerText == null || answerText.isEmpty() ? marker : answerText + "\n\n" + marker;
    }
}
