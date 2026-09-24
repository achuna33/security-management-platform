package com.codeaudit.code_audit_backend.analysis.chain.model;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * 证据引用：file:line 区间 + 片段哈希。边级证据守门（S4）用它做 re-grep 复验的锚点；
 * REFUTED 判定（S2）也必须至少引用一条。
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class EvidenceRef {

    private String file;

    private Integer lineStart;

    private Integer lineEnd;

    /** 证据片段的哈希（内容指纹），可为 null（仅有定位）。 */
    private String snippetHash;
}
