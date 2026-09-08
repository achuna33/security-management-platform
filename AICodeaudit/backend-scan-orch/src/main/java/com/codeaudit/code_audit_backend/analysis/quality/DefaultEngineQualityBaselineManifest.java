package com.codeaudit.code_audit_backend.analysis.quality;

import java.util.ArrayList;
import java.util.List;

/** JSON contract for a versioned default-engine quality corpus. */
public class DefaultEngineQualityBaselineManifest {

    private String baselineVersion;
    private String engineVersion;
    private double minimumPrecision;
    private double minimumRecall;
    private List<DefaultEngineQualityBaselineCase> cases =
            new ArrayList<DefaultEngineQualityBaselineCase>();

    public DefaultEngineQualityBaselineManifest() {
    }

    public String getBaselineVersion() {
        return baselineVersion;
    }

    public void setBaselineVersion(String baselineVersion) {
        this.baselineVersion = baselineVersion;
    }

    public String getEngineVersion() {
        return engineVersion;
    }

    public void setEngineVersion(String engineVersion) {
        this.engineVersion = engineVersion;
    }

    public double getMinimumPrecision() {
        return minimumPrecision;
    }

    public void setMinimumPrecision(double minimumPrecision) {
        this.minimumPrecision = minimumPrecision;
    }

    public double getMinimumRecall() {
        return minimumRecall;
    }

    public void setMinimumRecall(double minimumRecall) {
        this.minimumRecall = minimumRecall;
    }

    public List<DefaultEngineQualityBaselineCase> getCases() {
        return cases;
    }

    public void setCases(List<DefaultEngineQualityBaselineCase> cases) {
        this.cases = cases;
    }
}
