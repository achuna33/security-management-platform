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
    /** B2：索引格式版本（null/1=旧内嵌向量格式；2=向量外存 index.vec + 结构元数据）。 */
    private Integer indexVersion;
    /** B3：被配额/排除策略挡在索引外的文件清单（可见性——消除静默截断；上限 1000 条）。 */
    private List<String> excludedFiles = new ArrayList<String>();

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

    public Integer getIndexVersion() {
        return indexVersion;
    }

    public void setIndexVersion(Integer indexVersion) {
        this.indexVersion = indexVersion;
    }

    public List<String> getExcludedFiles() {
        return excludedFiles;
    }

    public void setExcludedFiles(List<String> excludedFiles) {
        this.excludedFiles = excludedFiles == null
                ? new ArrayList<String>() : excludedFiles;
    }
}
