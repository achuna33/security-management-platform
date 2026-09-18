package com.codeaudit.code_audit_backend.analysis.framework;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

public final class FrameworkModelEntry {

    private String id;
    private String kind;
    private String signature;
    private List<String> markers;
    /** source 条目的入口分类（SourceClassifier.SourceKind 名）：WEB_REQUEST/RPC/MQ/SCHEDULED/DESERIALIZATION 等。 */
    private String sourceKind;
    private Integer argIndex;
    private Integer fromArg;
    private Boolean toReturn;

    public String getId() {
        return id;
    }

    public void setId(String id) {
        this.id = id;
    }

    public String getKind() {
        return kind;
    }

    public void setKind(String kind) {
        this.kind = kind;
    }

    public String getSourceKind() {
        return sourceKind;
    }

    public void setSourceKind(String sourceKind) {
        this.sourceKind = sourceKind;
    }

    public String getSignature() {
        return signature;
    }

    public void setSignature(String signature) {
        this.signature = signature;
    }

    public List<String> getMarkers() {
        return markers == null ? Collections.<String>emptyList() : markers;
    }

    public void setMarkers(List<String> markers) {
        this.markers = markers == null ? null : new ArrayList<String>(markers);
    }

    public Integer getArgIndex() {
        return argIndex;
    }

    public void setArgIndex(Integer argIndex) {
        this.argIndex = argIndex;
    }

    public Integer getFromArg() {
        return fromArg;
    }

    public void setFromArg(Integer fromArg) {
        this.fromArg = fromArg;
    }

    public Boolean getToReturn() {
        return toReturn;
    }

    public void setToReturn(Boolean toReturn) {
        this.toReturn = toReturn;
    }
}
