package com.codeaudit.javaanalysisworker.inspect;

public class InspectAstRequest {
    private String entryName;
    private String sourceText;
    /** E-04：.class 字节码 Base64；与 sourceText 二选一。 */
    private String classBytesBase64;

    public String getEntryName() {
        return entryName;
    }

    public void setEntryName(String entryName) {
        this.entryName = entryName;
    }

    public String getSourceText() {
        return sourceText;
    }

    public void setSourceText(String sourceText) {
        this.sourceText = sourceText;
    }

    public String getClassBytesBase64() {
        return classBytesBase64;
    }

    public void setClassBytesBase64(String classBytesBase64) {
        this.classBytesBase64 = classBytesBase64;
    }
}
