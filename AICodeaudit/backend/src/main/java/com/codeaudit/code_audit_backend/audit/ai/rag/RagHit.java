package com.codeaudit.code_audit_backend.audit.ai.rag;

public final class RagHit {

    private final String path;
    private final String text;
    private final double score;

    public RagHit(String path, String text, double score) {
        this.path = path == null ? "" : path;
        this.text = text == null ? "" : text;
        this.score = score;
    }

    public String getPath() {
        return path;
    }

    public String getText() {
        return text;
    }

    public double getScore() {
        return score;
    }
}
