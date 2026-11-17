package com.codeaudit.code_audit_backend.audit.ai.rag;

import java.util.List;

public final class RagHit {

    private final String path;
    private final String text;
    private final double score;
    /** B1：1 起始行号（v1 索引无元数据时为 null）。 */
    private final Integer startLine;
    /** B1：1 结束行号（含）。 */
    private final Integer endLine;
    /** B1：块内符号（类名/方法名）。 */
    private final List<String> symbols;
    /** B1：文件类别 code/config/doc/frontend。 */
    private final String kind;

    public RagHit(String path, String text, double score) {
        this(path, text, score, null, null, null, null);
    }

    public RagHit(String path, String text, double score, Integer startLine, Integer endLine,
                  List<String> symbols, String kind) {
        this.path = path == null ? "" : path;
        this.text = text == null ? "" : text;
        this.score = score;
        this.startLine = startLine;
        this.endLine = endLine;
        this.symbols = symbols;
        this.kind = kind;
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

    public Integer getStartLine() {
        return startLine;
    }

    public Integer getEndLine() {
        return endLine;
    }

    public List<String> getSymbols() {
        return symbols;
    }

    public String getKind() {
        return kind;
    }
}
