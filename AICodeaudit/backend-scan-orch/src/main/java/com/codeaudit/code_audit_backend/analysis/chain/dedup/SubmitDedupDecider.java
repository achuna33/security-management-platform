package com.codeaudit.code_audit_backend.analysis.chain.dedup;

import lombok.Value;

import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/**
 * S8/TODO-076：提交去重判定（G3 循环内去重的判定核）——
 * submit_findings 前必须先查：NEW / VARIANT_OF(已知 id) / DUPLICATE。
 * 双报 dedup 从「事后收敛」上移为「循环内处置」的机制载体（母方案 §2.2 病根 3）。
 */
public final class SubmitDedupDecider {

    @Value
    public static class ProposedFinding {
        String chainId;
        String fingerprint;
        /** 与已知项的差异说明（链不同边/不同入口）——VARIANT_OF 必填。 */
        String variantNote;
    }

    public enum Verdict { NEW, VARIANT_OF, DUPLICATE }

    @Value
    public static class Decision {
        Verdict verdict;
        /** VARIANT_OF/DUPLICATE 时命中的已知 finding 标识。 */
        String matchedKnownId;
        String reason;
    }

    private final Map<String, String> knownByChainId = new HashMap<String, String>();
    private final Map<String, String> knownByFingerprint = new HashMap<String, String>();
    /** 同 chainId 已接受的变体数（VARIANT_OF 转 DUPLICATE 的界）。 */
    private final Map<String, Integer> acceptedVariantsByChain = new HashMap<String, Integer>();
    private final int maxVariantsPerChain;

    public SubmitDedupDecider(int maxVariantsPerChain) {
        this.maxVariantsPerChain = Math.max(1, maxVariantsPerChain);
    }

    /** 登记已知 finding（SAST/先前的 LLM 发现），供提交前比对。 */
    public void registerKnown(String knownId, String chainId, String fingerprint) {
        if (chainId != null) {
            knownByChainId.put(chainId, knownId);
        }
        if (fingerprint != null) {
            knownByFingerprint.put(fingerprint, knownId);
        }
    }

    public Decision decide(ProposedFinding proposal) {
        if (proposal == null) {
            return new Decision(Verdict.NEW, null, "空提议");
        }
        // 1) 指纹全等 → DUPLICATE（同一发现重报）
        if (proposal.getFingerprint() != null) {
            String known = knownByFingerprint.get(proposal.getFingerprint());
            if (known != null) {
                return new Decision(Verdict.DUPLICATE, known, "指纹全等");
            }
        }
        // 2) chainId 相同 → 同一 sink 同一路径：无差异说明即 DUPLICATE，
        //    有差异说明且未超变体界 → VARIANT_OF（链族内新变体，运营需合并视角）
        if (proposal.getChainId() != null) {
            String known = knownByChainId.get(proposal.getChainId());
            if (known != null) {
                Integer accepted = acceptedVariantsByChain.get(proposal.getChainId());
                int count = accepted == null ? 0 : accepted.intValue();
                boolean hasNote = proposal.getVariantNote() != null
                        && !proposal.getVariantNote().trim().isEmpty();
                if (!hasNote) {
                    return new Decision(Verdict.DUPLICATE, known, "同链无差异说明");
                }
                if (count >= maxVariantsPerChain) {
                    return new Decision(Verdict.DUPLICATE, known,
                            "同链变体超界（" + maxVariantsPerChain + "）——疑似刷报");
                }
                return new Decision(Verdict.VARIANT_OF, known,
                        "同链变体：" + proposal.getVariantNote());
            }
        }
        return new Decision(Verdict.NEW, null, "未知链且无指纹命中");
    }

    /** 提交被接受后记账（影响后续 VARIANT_OF/ DUPLICATE 判定）。 */
    public void accept(ProposedFinding proposal, String acceptedId) {
        if (proposal != null && proposal.getChainId() != null && acceptedId != null) {
            knownByChainId.putIfAbsent(proposal.getChainId(), acceptedId);
            Integer accepted = acceptedVariantsByChain.get(proposal.getChainId());
            acceptedVariantsByChain.put(proposal.getChainId(),
                    Integer.valueOf((accepted == null ? 0 : accepted.intValue()) + 1));
        }
    }

    public Set<String> knownChainIds() {
        return new HashSet<String>(knownByChainId.keySet());
    }
}
