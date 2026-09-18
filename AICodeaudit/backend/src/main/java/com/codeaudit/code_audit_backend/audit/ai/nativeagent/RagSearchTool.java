package com.codeaudit.code_audit_backend.audit.ai.nativeagent;

import com.codeaudit.code_audit_backend.audit.ai.rag.RagHit;
import com.codeaudit.code_audit_backend.audit.ai.rag.RagQuery;
import com.codeaudit.code_audit_backend.audit.ai.rag.RagRetriever;

import java.util.Collections;
import java.util.List;
import java.util.Map;

/**
 * 本地知识库检索。禁止调用 Dify Dataset。
 */
public final class RagSearchTool implements AgentTool {

    public static final String NAME = "rag_search";

    private final RagRetriever ragRetriever;

    public RagSearchTool(RagRetriever ragRetriever) {
        this.ragRetriever = ragRetriever;
    }

    @Override
    public String name() {
        return NAME;
    }

    @Override
    public String description() {
        return "按项目本地索引检索源码/文档块（关键词 + 同源 embedding）";
    }

    @Override
    public String execute(Map<String, Object> args) {
        if (ragRetriever == null || args == null) {
            return "";
        }
        Object pid = args.get("projectId");
        if (!(pid instanceof Long)) {
            return "";
        }
        String query = args.get("query") != null ? String.valueOf(args.get("query")) : "";
        int topK = 3;
        if (args.get("topK") instanceof Number) {
            topK = ((Number) args.get("topK")).intValue();
        }
        double minScore = 0.08d;
        if (args.get("minScore") instanceof Number) {
            minScore = ((Number) args.get("minScore")).doubleValue();
        }
        List<RagHit> hits = ragRetriever.retrieve(new RagQuery((Long) pid, query, topK, minScore));
        return format(hits);
    }

    static String format(List<RagHit> hits) {
        if (hits == null || hits.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        sb.append("【知识库摘录 ").append(NAME).append("】\n");
        for (int i = 0; i < hits.size(); i++) {
            RagHit hit = hits.get(i);
            sb.append(i + 1).append(". ").append(hit.getPath())
                    .append(" (score=").append(String.format("%.2f", hit.getScore())).append(")\n")
                    .append(hit.getText()).append("\n\n");
        }
        return sb.toString();
    }

    static List<RagHit> emptyHits() {
        return Collections.emptyList();
    }
}
