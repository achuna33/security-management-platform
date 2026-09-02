package com.codeaudit.code_audit_backend.analysis;

import lombok.Builder;
import lombok.Data;

import java.util.Set;

@Data
@Builder
public class AnalysisCapabilities {
    private Set<String> languages;
    private boolean sourceAnalysis;
    private boolean bytecodeAnalysis;
    private boolean mixedArtifactAnalysis;
    private boolean callGraph;
    private boolean pointsTo;
    private boolean contextSensitive;
    private boolean fieldSensitive;
    private boolean flowSensitive;
    private boolean incremental;
    private boolean frameworkModels;
    private boolean evidencePath;
    private boolean cancellation;
    private boolean legacyNeo4jTaint;
    private boolean externalProcess;
    private boolean requiresSastPermit;
}
