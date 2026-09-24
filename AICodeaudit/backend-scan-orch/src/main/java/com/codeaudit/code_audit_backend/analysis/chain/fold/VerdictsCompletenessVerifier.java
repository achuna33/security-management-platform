package com.codeaudit.code_audit_backend.analysis.chain.fold;

import lombok.Builder;
import lombok.Value;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * S5/TODO-073：GRAPH 模式判定完备性校验（INV-4 终态的判定侧）。
 * 枚举层由图构造保证 ⊇；本类只校验判定层：每条枚举链必须有 verdict、
 * REFUTED 必带证据；模型输出的未知 chainId 不进判定集——转 proposed_chains 通道
 * （先核边后成链，次序不可倒置）。
 */
public final class VerdictsCompletenessVerifier {

    @Value
    @Builder
    public static class Disposition {
        String chainId;
        String verdict;
        String refuteReason;
        int evidenceCount;
    }

    public static final class Result {
        /** 枚举链中缺 verdict 的（完备性违规主体）。 */
        public final List<String> missingVerdicts = new ArrayList<String>();
        /** REFUTED 缺原因或缺证据。 */
        public final List<String> refutedWithoutEvidence = new ArrayList<String>();
        /** 模型输出中不属于枚举集的 chainId → proposed_chains 通道。 */
        public final List<String> unknownChainIds = new ArrayList<String>();

        public boolean isClean() {
            return missingVerdicts.isEmpty() && refutedWithoutEvidence.isEmpty();
        }
    }

    /**
     * @param enumeratedChainIds 图枚举（或折叠后代表元）的 chainId 全集
     * @param dispositions       模型判定输出
     */
    public static Result verify(Set<String> enumeratedChainIds, List<Disposition> dispositions) {
        Result result = new Result();
        Set<String> covered = new HashSet<String>();
        if (dispositions != null) {
            for (Disposition disposition : dispositions) {
                if (disposition == null || !StringUtils.hasText(disposition.getChainId())) {
                    continue;
                }
                String chainId = disposition.getChainId().trim();
                if (enumeratedChainIds == null || !enumeratedChainIds.contains(chainId)) {
                    result.unknownChainIds.add(chainId); // 转修边通道（S4）
                    continue;
                }
                covered.add(chainId);
                if (!StringUtils.hasText(disposition.getVerdict())) {
                    result.missingVerdicts.add(chainId);
                } else if ("REFUTED".equals(disposition.getVerdict())
                        && (!StringUtils.hasText(disposition.getRefuteReason())
                        || disposition.getEvidenceCount() <= 0)) {
                    result.refutedWithoutEvidence.add(chainId);
                }
            }
        }
        if (enumeratedChainIds != null) {
            for (String chainId : enumeratedChainIds) {
                if (!covered.contains(chainId)) {
                    result.missingVerdicts.add(chainId);
                }
            }
        }
        return result;
    }
}
