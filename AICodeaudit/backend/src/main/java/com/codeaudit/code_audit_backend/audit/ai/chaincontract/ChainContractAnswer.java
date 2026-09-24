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
