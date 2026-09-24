package com.codeaudit.code_audit_backend.audit.ai.chaincontract;

import com.codeaudit.code_audit_backend.analysis.chain.model.ChainVerdict;
import com.codeaudit.code_audit_backend.analysis.chain.model.EvidenceRef;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.List;

/**
 * S2/TODO-070 PR-3：模型判定 → 链级判定映射（落链表前的清洗）。
 * 不合规的 REFUTED（缺原因/证据）跳过不落——它们已由超集校验按违规标记，
 * 落库侧只接受满足 KD4 逃生门的判定；未知 verdict 跳过。
 */
public final class ChainContractVerdicts {

    private ChainContractVerdicts() {
    }

    public static List<ChainVerdict> fromDispositions(ChainContractAnswer answer, String model) {
        List<ChainVerdict> verdicts = new ArrayList<ChainVerdict>();
        if (answer == null || answer.getChains() == null) {
            return verdicts;
        }
        for (ChainContractAnswer.ChainDisposition disposition : answer.getChains()) {
            if (disposition == null || !StringUtils.hasText(disposition.getChainId())
                    || !StringUtils.hasText(disposition.getVerdict())) {
                continue;
            }
            ChainVerdict.Verdict verdict = parseVerdict(disposition.getVerdict());
            if (verdict == null) {
                continue;
            }
            ChainVerdict.RefuteReason refuteReason = StringUtils.hasText(disposition.getRefuteReason())
                    ? parseRefuteReason(disposition.getRefuteReason()) : null;
            List<EvidenceRef> evidenceRefs = new ArrayList<EvidenceRef>();
            if (disposition.getEvidenceRefs() != null) {
                for (ChainContractAnswer.EvidenceLine line : disposition.getEvidenceRefs()) {
                    if (line != null && StringUtils.hasText(line.getFile())) {
                        evidenceRefs.add(EvidenceRef.builder()
                                .file(line.getFile())
                                .lineStart(line.getLineStart())
                                .lineEnd(line.getLineEnd())
                                .build());
                    }
                }
            }
            // REFUTED 硬校验（与 attachVerdict 同口径）：缺原因或证据 → 跳过（违规已另行标记）
            if (verdict == ChainVerdict.Verdict.REFUTED
                    && (refuteReason == null || evidenceRefs.isEmpty())) {
                continue;
            }
            verdicts.add(ChainVerdict.builder()
                    .chainId(disposition.getChainId().trim())
                    .verdict(verdict)
                    .refuteReason(refuteReason)
                    .evidenceRefs(evidenceRefs)
                    .note(disposition.getNote())
                    .model(model)
                    .build());
        }
        return verdicts;
    }

    private static ChainVerdict.Verdict parseVerdict(String raw) {
        if ("CONFIRMED".equals(raw)) {
            return ChainVerdict.Verdict.CONFIRMED;
        }
        if ("REFUTED".equals(raw)) {
            return ChainVerdict.Verdict.REFUTED;
        }
        if ("INCONCLUSIVE".equals(raw)) {
            return ChainVerdict.Verdict.INCONCLUSIVE;
        }
        return null;
    }

    private static ChainVerdict.RefuteReason parseRefuteReason(String raw) {
        try {
            return ChainVerdict.RefuteReason.valueOf(raw.trim().toUpperCase());
        } catch (IllegalArgumentException e) {
            return ChainVerdict.RefuteReason.OTHER;
        }
    }
}
