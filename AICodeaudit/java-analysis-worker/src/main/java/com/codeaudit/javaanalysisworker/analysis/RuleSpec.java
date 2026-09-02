package com.codeaudit.javaanalysisworker.analysis;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

public class RuleSpec {

    private String ruleCode;
    private String name;
    private String description;
    private String severity;
    private String type;
    private String kind;
    private List<String> sourceKinds = new ArrayList<String>();
    private List<String> sourcePatterns = new ArrayList<String>();
    private List<String> sinkPatterns = new ArrayList<String>();
    private List<String> sanitizerPatterns = new ArrayList<String>();
    private Map<String, Object> options;

    public String getRuleCode() {
        return ruleCode;
    }

    public void setRuleCode(String ruleCode) {
        this.ruleCode = ruleCode;
    }

    public String getName() {
        return name;
    }

    public void setName(String name) {
        this.name = name;
    }

    public String getDescription() {
        return description;
    }

    public void setDescription(String description) {
        this.description = description;
    }

    public String getSeverity() {
        return severity;
    }

    public void setSeverity(String severity) {
        this.severity = severity;
    }

    public String getType() {
        return type;
    }

    public void setType(String type) {
        this.type = type;
    }

    public String getKind() {
        return kind;
    }

    public void setKind(String kind) {
        this.kind = kind;
    }

    public List<String> getSourceKinds() {
        return sourceKinds;
    }

    public void setSourceKinds(List<String> sourceKinds) {
        this.sourceKinds = sourceKinds;
    }

    public List<String> getSourcePatterns() {
        return sourcePatterns;
    }

    public void setSourcePatterns(List<String> sourcePatterns) {
        this.sourcePatterns = sourcePatterns;
    }

    public List<String> getSinkPatterns() {
        return sinkPatterns;
    }

    public void setSinkPatterns(List<String> sinkPatterns) {
        this.sinkPatterns = sinkPatterns;
    }

    public List<String> getSanitizerPatterns() {
        return sanitizerPatterns;
    }

    public void setSanitizerPatterns(List<String> sanitizerPatterns) {
        this.sanitizerPatterns = sanitizerPatterns;
    }

    public Map<String, Object> getOptions() {
        return options;
    }

    public void setOptions(Map<String, Object> options) {
        this.options = options;
    }
}
