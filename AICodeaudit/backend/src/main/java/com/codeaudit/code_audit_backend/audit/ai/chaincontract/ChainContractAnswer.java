package com.codeaudit.code_audit_backend.audit.ai.chaincontract;

import lombok.Data;

import java.util.ArrayList;
import java.util.List;

/**
 * S2/TODO-070：链级输出契约的回答侧模型（INJECT 模式）。
 * 模型对注入链清单逐条回填 chainId + verdict；REFUTED 必须携带原因与证据（KD4 逃生门）。
 */
@Data
public class ChainContractAnswer {

    /** 回填的链处置：chainId + verdict + 否决信息。 */
    private List<ChainDisposition> chains = new ArrayList<>();

    /** 是否解析出了 chains 数组（老模型/老格式可能没有）。 */
    private boolean chainsPresent;

    /** S4/TODO-072：模型提议的修边（断链修复），经 EdgeProposalIntake 守门后入图。 */
    private java.util.List<EdgeProposalItem> proposedEdges = new java.util.ArrayList<>();

    /** S5/TODO-073：GRAPH 模式 verdicts-only 判定数组（同 chains 元素形态，免回填边序列）。 */
    private java.util.List<ChainDisposition> verdicts = new java.util.ArrayList<>();

    /**
     * TODO-250 Tier A：模型声明的全局性零命中证据（可选）——仅当本轮已用工具实际验证过
     * 「pattern 在项目制品内零命中」时输出；服务端经 {@link GlobalRefutationVerifier}
     * 独立复验，全部通过才允许继承写落到未判定链，任一失败整组放弃。
     */
    private java.util.List<GlobalRefutation> globalRefutations = new java.util.ArrayList<>();

    /** 判定源优先级：verdicts（GRAPH）→ chains（INJECT/兼容）。 */
    public java.util.List<ChainDisposition> effectiveDispositions() {
        return verdicts != null && !verdicts.isEmpty() ? verdicts : chains;
    }

    /** TODO-250 Tier A：全局零命中断言（kind=PATTERN_ABSENT / corpus=project；服务端独立复验）。 */
    @Data
    public static class GlobalRefutation {
        private String kind;
        private String pattern;
        private String corpus;
        private String claim;
    }

    @Data
    public static class EdgeProposalItem {
        private String from;
        private String to;
        private String kind;
        private String file;
        private Integer lineStart;
        private Integer lineEnd;
        private String snippet;
    }

    @Data
    public static class ChainDisposition {
        private String chainId;
        private String verdict;
        private String refuteReason;
        private List<EvidenceLine> evidenceRefs = new ArrayList<>();
        private String note;
    }

    @Data
    public static class EvidenceLine {
        private String file;
        private Integer lineStart;
        private Integer lineEnd;
    }
}
