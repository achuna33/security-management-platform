package com.codeaudit.code_audit_backend.audit.ai.rag;

public final class RagQuery {

    private final Long projectId;
    private final String query;
    private final int topK;
    private final double minScore;

    public RagQuery(Long projectId, String query, int topK, double minScore) {
        this.projectId = projectId;
        this.query = query == null ? "" : query;
        this.topK = topK <= 0 ? 5 : topK;
        this.minScore = minScore;
    }

    public Long getProjectId() {
        return projectId;
    }

    public String getQuery() {
        return query;
    }

    public int getTopK() {
        return topK;
    }

    public double getMinScore() {
        return minScore;
    }
}
