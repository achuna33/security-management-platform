package com.codeaudit.code_audit_backend.analysis;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.List;

@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@JsonIgnoreProperties(ignoreUnknown = true)
public class AnalysisArtifactRefs {
    private String callGraphRef;
    private String sarifRef;
    private String evidenceRef;
    private String logRef;
    private String artifactPath;
    private String artifactSha256;
    private String rulePackVersion;
    private Integer textArtifactCount;
    private List<String> sampleTextArtifacts;
    private String requestedClasspathMode;
    private String effectiveClasspathMode;
    private String classpathResolutionStatus;
    private String classpathFingerprint;
    private Integer classpathEntryCount;
    private Integer classFileCount;
    private Integer declaredClassCount;
    private Integer jvmMethodCount;
    private Integer unresolvedClassCount;
    private Integer archiveCount;
    private Integer nestedArchiveCount;
    private Integer scannedArchiveEntryCount;
    private Boolean artifactScanTruncated;
    private List<String> sampleClasspathEntries;
    private List<String> sampleDeclaredClasses;
    private List<String> sampleJvmMethodSignatures;
    private List<String> sampleUnresolvedClasses;
}
