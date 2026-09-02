package com.codeaudit.reviewer.model;

import java.util.ArrayList;
import java.util.List;

public class ReviewResponse {
    private List<ReviewDecision> decisions = new ArrayList<>();
    private List<String> acceptedFingerprints = new ArrayList<>();
    private List<String> rejectedFingerprints = new ArrayList<>();
    private List<String> capabilityGaps = new ArrayList<>();
    private String summary;
    private String promptVersion;

    public List<ReviewDecision> getDecisions() {
        return decisions;
    }

    public void setDecisions(List<ReviewDecision> decisions) {
        this.decisions = decisions;
    }

    public List<String> getAcceptedFingerprints() {
        return acceptedFingerprints;
    }

    public void setAcceptedFingerprints(List<String> acceptedFingerprints) {
        this.acceptedFingerprints = acceptedFingerprints;
    }

    public List<String> getRejectedFingerprints() {
        return rejectedFingerprints;
    }

    public void setRejectedFingerprints(List<String> rejectedFingerprints) {
        this.rejectedFingerprints = rejectedFingerprints;
    }

    public List<String> getCapabilityGaps() {
        return capabilityGaps;
    }

    public void setCapabilityGaps(List<String> capabilityGaps) {
        this.capabilityGaps = capabilityGaps;
    }

    public String getSummary() {
        return summary;
    }

    public void setSummary(String summary) {
        this.summary = summary;
    }

    public String getPromptVersion() {
        return promptVersion;
    }

    public void setPromptVersion(String promptVersion) {
        this.promptVersion = promptVersion;
    }
}
