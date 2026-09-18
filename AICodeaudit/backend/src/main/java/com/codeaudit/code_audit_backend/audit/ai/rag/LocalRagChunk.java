package com.codeaudit.code_audit_backend.audit.ai.rag;

public final class LocalRagChunk {

    private String id;
    private String path;
    private String text;
    private float[] embedding;

    public LocalRagChunk() {
    }

    public LocalRagChunk(String id, String path, String text) {
        this.id = id;
        this.path = path;
        this.text = text;
        this.embedding = HashedEmbedding.embed(text);
    }

    public String getId() {
        return id;
    }

    public void setId(String id) {
        this.id = id;
    }

    public String getPath() {
        return path;
    }

    public void setPath(String path) {
        this.path = path;
    }

    public String getText() {
        return text;
    }

    public void setText(String text) {
        this.text = text;
    }

    public float[] getEmbedding() {
        return embedding;
    }

    public void setEmbedding(float[] embedding) {
        this.embedding = embedding;
    }
}
