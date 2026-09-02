package com.codeaudit.code_audit_backend.analysis.quality;

/** A versioned corpus entry for the Java default-engine quality baseline. */
public class DefaultEngineQualityBaselineCase {

    private String caseId;
    private String ruleCode;
    private String category;
    private String artifactKind;
    private String fixturePath;
    private boolean expectedVulnerable;

    public DefaultEngineQualityBaselineCase() {
    }

    public DefaultEngineQualityBaselineCase(String caseId,
                                            String ruleCode,
                                            String category,
                                            String artifactKind,
                                            String fixturePath,
                                            boolean expectedVulnerable) {
        this.caseId = caseId;
        this.ruleCode = ruleCode;
        this.category = category;
        this.artifactKind = artifactKind;
        this.fixturePath = fixturePath;
        this.expectedVulnerable = expectedVulnerable;
    }

    public String getCaseId() {
        return caseId;
    }

    public void setCaseId(String caseId) {
        this.caseId = caseId;
    }

    public String getRuleCode() {
        return ruleCode;
    }

    public void setRuleCode(String ruleCode) {
        this.ruleCode = ruleCode;
    }

    public String getCategory() {
        return category;
    }

    public void setCategory(String category) {
        this.category = category;
    }

    public String getArtifactKind() {
        return artifactKind;
    }

    public void setArtifactKind(String artifactKind) {
        this.artifactKind = artifactKind;
    }

    public String getFixturePath() {
        return fixturePath;
    }

    public void setFixturePath(String fixturePath) {
        this.fixturePath = fixturePath;
    }

    public boolean isExpectedVulnerable() {
        return expectedVulnerable;
    }

    public void setExpectedVulnerable(boolean expectedVulnerable) {
        this.expectedVulnerable = expectedVulnerable;
    }
}
