package com.codeaudit.javaanalysisworker.analysis;

import java.util.ArrayList;
import java.util.List;

public class RulePack {

    private String schemaVersion;
    private String version;
    private List<RuleSpec> rules = new ArrayList<RuleSpec>();

    public String getSchemaVersion() {
        return schemaVersion;
    }

    public void setSchemaVersion(String schemaVersion) {
        this.schemaVersion = schemaVersion;
    }

    public String getVersion() {
        return version;
    }

    public void setVersion(String version) {
        this.version = version;
    }

    public List<RuleSpec> getRules() {
        return rules;
    }

    public void setRules(List<RuleSpec> rules) {
        this.rules = rules;
    }
}
