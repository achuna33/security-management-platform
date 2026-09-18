package com.codeaudit.code_audit_backend.analysis.framework;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

public final class FrameworkModelPack {

    private String modelId;
    private String version;
    private String language;
    private List<FrameworkModelEntry> entries;

    public String getModelId() {
        return modelId;
    }

    public void setModelId(String modelId) {
        this.modelId = modelId;
    }

    public String getVersion() {
        return version;
    }

    public void setVersion(String version) {
        this.version = version;
    }

    public String getLanguage() {
        return language;
    }

    public void setLanguage(String language) {
        this.language = language;
    }

    public List<FrameworkModelEntry> getEntries() {
        return entries == null ? Collections.<FrameworkModelEntry>emptyList() : entries;
    }

    public void setEntries(List<FrameworkModelEntry> entries) {
        this.entries = entries == null ? null : new ArrayList<FrameworkModelEntry>(entries);
    }

    public boolean hasKind(String kind) {
        if (kind == null) {
            return false;
        }
        for (FrameworkModelEntry entry : getEntries()) {
            if (entry != null && kind.equalsIgnoreCase(entry.getKind())) {
                return true;
            }
        }
        return false;
    }
}
