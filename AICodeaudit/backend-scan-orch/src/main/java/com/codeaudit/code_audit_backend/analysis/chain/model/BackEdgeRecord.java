package com.codeaudit.code_audit_backend.analysis.chain.model;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * 环折叠记录：路径归一时被折叠的回边（A→B→C→B→D 中的 C→B）。
 * 只作诊断留痕，不参与 chainId。
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class BackEdgeRecord {

    /** 回边起点（折叠前路径中的前一节点键）。 */
    private String fromKey;

    /** 被折叠的重复节点键。 */
    private String toKey;

    /** 折叠发生处的原始位置（从 1 计）。 */
    private int foldedAtIndex;
}
