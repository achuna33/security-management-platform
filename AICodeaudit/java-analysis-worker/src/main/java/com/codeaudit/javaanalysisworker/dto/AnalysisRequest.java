package com.codeaudit.javaanalysisworker.dto;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

import java.util.List;
import java.util.Map;

@JsonIgnoreProperties(ignoreUnknown = true)
public class AnalysisRequest {

    private String analysisRunId;
    private Long taskId;
    private Long projectId;
    private String revision;
    private String engine;
    private String artifactPath;
    private String artifactSha256;
    private String artifactType;
    private Long artifactSize;
    private String language;
    private String profile;
    private String classpathMode;
    private List<String> changedFiles;
    private List<String> impactedMethods;
    private List<String> candidateSinkMethods;
    private List<String> ruleCodes;
    private String modelPackVersion;
    private String baselineRunId;
    private Map<String, Object> resourceLimits;
    private Map<String, Object> analyzerOptions;

    public String getAnalysisRunId() {
        return analysisRunId;
    }

    public void setAnalysisRunId(String analysisRunId) {
        this.analysisRunId = analysisRunId;
    }

    public Long getTaskId() {
        return taskId;
    }

    public void setTaskId(Long taskId) {
        this.taskId = taskId;
    }

    public Long getProjectId() {
        return projectId;
    }

    public void setProjectId(Long projectId) {
        this.projectId = projectId;
    }

    public String getRevision() {
        return revision;
    }

    public void setRevision(String revision) {
        this.revision = revision;
    }

    public String getEngine() {
        return engine;
    }

    public void setEngine(String engine) {
        this.engine = engine;
    }

    public String getArtifactPath() {
        return artifactPath;
    }

    public void setArtifactPath(String artifactPath) {
        this.artifactPath = artifactPath;
    }

    public String getArtifactSha256() {
        return artifactSha256;
    }

    public void setArtifactSha256(String artifactSha256) {
        this.artifactSha256 = artifactSha256;
    }

    public String getArtifactType() {
        return artifactType;
    }

    public void setArtifactType(String artifactType) {
        this.artifactType = artifactType;
    }

    public Long getArtifactSize() {
        return artifactSize;
    }

    public void setArtifactSize(Long artifactSize) {
        this.artifactSize = artifactSize;
    }

    public String getLanguage() {
        return language;
    }

    public void setLanguage(String language) {
        this.language = language;
    }

    public String getProfile() {
        return profile;
    }

    public void setProfile(String profile) {
        this.profile = profile;
    }

    public String getClasspathMode() {
        return classpathMode;
    }

    public void setClasspathMode(String classpathMode) {
        this.classpathMode = classpathMode;
    }

    public List<String> getChangedFiles() {
        return changedFiles;
    }

    public void setChangedFiles(List<String> changedFiles) {
        this.changedFiles = changedFiles;
    }

    public List<String> getImpactedMethods() {
        return impactedMethods;
    }

    public void setImpactedMethods(List<String> impactedMethods) {
        this.impactedMethods = impactedMethods;
    }

    public List<String> getCandidateSinkMethods() {
        return candidateSinkMethods;
    }

    public void setCandidateSinkMethods(List<String> candidateSinkMethods) {
        this.candidateSinkMethods = candidateSinkMethods;
    }

    public List<String> getRuleCodes() {
        return ruleCodes;
    }

    public void setRuleCodes(List<String> ruleCodes) {
        this.ruleCodes = ruleCodes;
    }

    public String getModelPackVersion() {
        return modelPackVersion;
    }

    public void setModelPackVersion(String modelPackVersion) {
        this.modelPackVersion = modelPackVersion;
    }

    public String getBaselineRunId() {
        return baselineRunId;
    }

    public void setBaselineRunId(String baselineRunId) {
        this.baselineRunId = baselineRunId;
    }

    public Map<String, Object> getResourceLimits() {
        return resourceLimits;
    }

    public void setResourceLimits(Map<String, Object> resourceLimits) {
        this.resourceLimits = resourceLimits;
    }

    public Map<String, Object> getAnalyzerOptions() {
        return analyzerOptions;
    }

    public void setAnalyzerOptions(Map<String, Object> analyzerOptions) {
        this.analyzerOptions = analyzerOptions;
    }
}
