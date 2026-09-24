package com.codeaudit.code_audit_backend.analysis.chain.model;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * 覆盖标注（母方案 KD3）：链枚举的完整性声明，BOUNDED 必须携带触界类型与界值。
 * 无标注（null）在 INJECT 模式下合法；GRAPH 模式下缺失即校验失败（S5 验收口径）。
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class CoverageNote {

    public enum Status { COMPLETE, BOUNDED }

    public enum BoundKind { DEPTH, CHAINS, BRANCH, TIME }

    private Status status;

    /** 仅 BOUNDED 时有意义。 */
    private BoundKind boundKind;

    /** 界值（深度/链数/分支数/毫秒），仅 BOUNDED 时有意义。 */
    private Integer boundValue;

    /** 人读理由（如「邻域超 25 分支截断」）。 */
    private String reason;
}
