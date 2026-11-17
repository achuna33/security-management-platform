package com.codeaudit.code_audit_backend.audit.ai.rag;

import java.util.List;

public final class LocalRagChunk {

    private String id;
    private String path;
    private String text;
    private float[] embedding;
    /** B1：1 起始行号（结构感知切块携带；旧索引无此字段=null）。 */
    private Integer startLine;
    /** B1：1 结束行号（含）。 */
    private Integer endLine;
    /** B1：块内符号（类名/方法名，正则提取，≤6）。 */
    private List<String> symbols;
    /** B1：文件类别 code/config/doc/frontend/other。 */
    private String kind;
    /** B1：语言短码（扩展名）。 */
    private String lang;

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

    public Integer getStartLine() {
        return startLine;
    }

    public void setStartLine(Integer startLine) {
        this.startLine = startLine;
    }

    public Integer getEndLine() {
        return endLine;
    }

    public void setEndLine(Integer endLine) {
        this.endLine = endLine;
    }

    public List<String> getSymbols() {
        return symbols;
    }

    public void setSymbols(List<String> symbols) {
        this.symbols = symbols;
    }

    public String getKind() {
        return kind;
    }

    public void setKind(String kind) {
        this.kind = kind;
    }

    public String getLang() {
        return lang;
    }

    public void setLang(String lang) {
        this.lang = lang;
    }
}
