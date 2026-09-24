package com.codeaudit.code_audit_backend.analysis.chain.model;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.List;

/**
 * 链级判定（S2 输出契约的判定层）：枚举层只增不减（INV-4），判定层可确认可否决，
 * 但 REFUTED 必须携带否决原因与至少一条证据——「出现但被证据否决」是超集不变量的逃生门（KD4）。
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class ChainVerdict {

    public enum Verdict { CONFIRMED, REFUTED, INCONCLUSIVE }

    public enum RefuteReason { SANITIZER_ON_ALL_PATHS, UNREACHABLE_ENTRY, TAINT_LOSS, OTHER }

    private String chainId;

    private Verdict verdict;

    /** 仅 REFUTED 必填（校验层强制）。 */
    private RefuteReason refuteReason;

    /** 否决/确认证据；REFUTED 至少一条。 */
    private List<EvidenceRef> evidenceRefs;

    /** 模型自由叙述（人读）。 */
    private String note;

    /** 产生判定的模型快照名（追溯用）。 */
    private String model;

    /** S5/TODO-073：判定是否继承自等价类代表元（true = 非直接判定，展开可溯源）。 */
    private Boolean verdictInherited;

    /** S5：来源代表元的 chainId（verdictInherited=true 时必填）。 */
    private String representativeOf;
}
