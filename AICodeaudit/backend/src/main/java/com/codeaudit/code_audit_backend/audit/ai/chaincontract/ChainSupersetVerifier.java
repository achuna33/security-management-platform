package com.codeaudit.code_audit_backend.audit.ai.chaincontract;

import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * S2/TODO-070：超集校验器（INV-4 v1：注入保底）。
 * 枚举层：注入链（expected）必须全部出现在输出 chains 中（chainId 归一后）；
 * 判定层：REFUTED 必须带原因与至少一条 file 证据——「出现但被证据否决」合法，静默缺失违规。
 */
public final class ChainSupersetVerifier {

    private ChainSupersetVerifier() {
    }

    public static class Violations {
        /** 注入但模型未处置的链（超集违规主体）。 */
        public final List<String> missingChainIds = new ArrayList<>();
        /** REFUTED 但缺原因或缺证据的链。 */
        public final List<String> refutedWithoutEvidence = new ArrayList<>();
        /** chainId 格式非法（非 64 位十六进制）的输出项。 */
        public final List<String> malformedChainIds = new ArrayList<>();
        /** verdict 无法识别的输出项。 */
        public final List<String> unknownVerdicts = new ArrayList<>();

        public boolean isEmpty() {
            return missingChainIds.isEmpty() && refutedWithoutEvidence.isEmpty()
                    && malformedChainIds.isEmpty() && unknownVerdicts.isEmpty();
        }

        public String summary() {
            StringBuilder sb = new StringBuilder();
            if (!missingChainIds.isEmpty()) {
                sb.append("missing=").append(missingChainIds.size());
            }
            if (!refutedWithoutEvidence.isEmpty()) {
                sb.append(sb.length() > 0 ? "," : "").append("refutedNoEvidence=")
                        .append(refutedWithoutEvidence.size());
            }
            if (!malformedChainIds.isEmpty()) {
                sb.append(sb.length() > 0 ? "," : "").append("malformed=").append(malformedChainIds.size());
            }
            if (!unknownVerdicts.isEmpty()) {
                sb.append(sb.length() > 0 ? "," : "").append("unknownVerdict=").append(unknownVerdicts.size());
            }
            return sb.length() > 0 ? sb.toString() : "clean";
        }
    }

    public static Violations verify(List<AuditChain> expected, ChainContractAnswer answer) {
        Violations violations = new Violations();
        Set<String> dispositionIds = new HashSet<>();
        if (answer != null && answer.getChains() != null) {
            for (ChainContractAnswer.ChainDisposition disposition : answer.getChains()) {
                if (disposition == null || !StringUtils.hasText(disposition.getChainId())) {
                    continue;
                }
                String chainId = disposition.getChainId().trim();
                if (!chainId.matches("[0-9a-f]{64}")) {
                    violations.malformedChainIds.add(chainId);
                    continue;
                }
                dispositionIds.add(chainId);
                if ("REFUTED".equals(disposition.getVerdict())
                        && (!StringUtils.hasText(disposition.getRefuteReason())
                        || disposition.getEvidenceRefs() == null || disposition.getEvidenceRefs().isEmpty())) {
                    violations.refutedWithoutEvidence.add(chainId);
                }
                if (disposition.getVerdict() != null
                        && !"CONFIRMED".equals(disposition.getVerdict())
                        && !"REFUTED".equals(disposition.getVerdict())
                        && !"INCONCLUSIVE".equals(disposition.getVerdict())) {
                    violations.unknownVerdicts.add(chainId);
                }
            }
        }
        if (expected != null) {
            for (AuditChain chain : expected) {
                if (chain == null || !StringUtils.hasText(chain.getChainId())) {
                    continue;
                }
                if (!dispositionIds.contains(chain.getChainId())) {
                    violations.missingChainIds.add(chain.getChainId());
                }
            }
        }
        return violations;
    }
}
