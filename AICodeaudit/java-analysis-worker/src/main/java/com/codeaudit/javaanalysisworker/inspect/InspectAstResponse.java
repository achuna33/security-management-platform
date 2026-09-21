package com.codeaudit.javaanalysisworker.inspect;

public class InspectAstResponse {
    private String entryName;
    private String language;
    private String astText;
    private String parser;
    private Boolean parseError;
    private Boolean truncated;

    public String getEntryName() {
        return entryName;
    }

    public void setEntryName(String entryName) {
        this.entryName = entryName;
    }

    public String getLanguage() {
        return language;
    }

    public void setLanguage(String language) {
        this.language = language;
    }

    public String getAstText() {
        return astText;
    }

    public void setAstText(String astText) {
        this.astText = astText;
    }

    public String getParser() {
        return parser;
    }

    public void setParser(String parser) {
        this.parser = parser;
    }

    public Boolean getParseError() {
        return parseError;
    }

    public void setParseError(Boolean parseError) {
        this.parseError = parseError;
    }

    public Boolean getTruncated() {
        return truncated;
    }

    public void setTruncated(Boolean truncated) {
        this.truncated = truncated;
    }
}
