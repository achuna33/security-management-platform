package com.codeaudit.verifier.model;

public class VerificationHandle {
    private String runId;
    private String state;
    private String template;

    public VerificationHandle() {
    }

    public VerificationHandle(String runId, String state, String template) {
        this.runId = runId;
        this.state = state;
        this.template = template;
    }

    public String getRunId() {
        return runId;
    }

    public void setRunId(String runId) {
        this.runId = runId;
    }

    public String getState() {
        return state;
    }

    public void setState(String state) {
        this.state = state;
    }

    public String getTemplate() {
        return template;
    }

    public void setTemplate(String template) {
        this.template = template;
    }
}
