package com.codeaudit.verifier.model;

import java.util.List;

public class VerifierStatus {
    private String state;
    private String version;
    private List<String> templates;

    public VerifierStatus(String state, String version, List<String> templates) {
        this.state = state;
        this.version = version;
        this.templates = templates;
    }

    public String getState() {
        return state;
    }

    public String getVersion() {
        return version;
    }

    public List<String> getTemplates() {
        return templates;
    }
}
