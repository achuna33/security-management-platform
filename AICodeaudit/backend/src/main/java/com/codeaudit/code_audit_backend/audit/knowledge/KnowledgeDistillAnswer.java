package com.codeaudit.code_audit_backend.audit.knowledge;

import lombok.Data;

import java.util.ArrayList;
import java.util.List;

/**
 * 知识蒸馏 Agent 结构化输出载体。
 * 契约：{ facts:[{ kind, title, content, evidence:[{file,line,quote}], confidence, updateOf }] }。
 * updateOf 可选：本轮事实是「已沉淀知识」里某一条的再表述时填那一条的 id（提示词里带清单时才有）。
 */
@Data
public class KnowledgeDistillAnswer {

    private boolean jsonPresent;
    private List<DistillFact> facts = new ArrayList<DistillFact>();

    @Data
    public static class DistillFact {
        private String kind;
        private String title;
        private String content;
        private List<EvidenceRef> evidence = new ArrayList<EvidenceRef>();
        private Double confidence;
        /** 被再表述的那条已沉淀知识的 id；新事实为 null。 */
        private Long updateOf;
    }

    @Data
    public static class EvidenceRef {
        private String file;
        private Integer line;
        private String quote;
    }
}
