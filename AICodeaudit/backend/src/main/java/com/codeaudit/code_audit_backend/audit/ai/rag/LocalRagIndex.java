package com.codeaudit.code_audit_backend.audit.ai.rag;

import java.util.ArrayList;
import java.util.List;

public final class LocalRagIndex {

    private Long projectId;
    private String updatedAt;
    private int chunkCount;
    private int fileCount;
    private String embeddingSource;
    private String embeddingModel;
    private List<LocalRagChunk> chunks = new ArrayList<LocalRagChunk>();

    public Long getProjectId() {
        return projectId;
    }

    public void setProjectId(Long projectId) {
        this.projectId = projectId;
    }

    public String getUpdatedAt() {
        return updatedAt;
    }

    public void setUpdatedAt(String updatedAt) {
        this.updatedAt = updatedAt;
    }

    public int getChunkCount() {
        return chunkCount;
    }

    public void setChunkCount(int chunkCount) {
        this.chunkCount = chunkCount;
    }

    public int getFileCount() {
        return fileCount;
    }

    public void setFileCount(int fileCount) {
        this.fileCount = fileCount;
    }

    public List<LocalRagChunk> getChunks() {
        return chunks;
    }

    public void setChunks(List<LocalRagChunk> chunks) {
        this.chunks = chunks == null ? new ArrayList<LocalRagChunk>() : chunks;
    }

    public String getEmbeddingSource() {
        return embeddingSource;
    }

    public void setEmbeddingSource(String embeddingSource) {
        this.embeddingSource = embeddingSource;
    }

    public String getEmbeddingModel() {
        return embeddingModel;
    }

    public void setEmbeddingModel(String embeddingModel) {
        this.embeddingModel = embeddingModel;
    }
}
