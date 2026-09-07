package com.codeaudit.code_audit_backend.analysis;

import lombok.Builder;
import lombok.Data;

import java.util.Set;

@Data
@Builder
public class AnalysisCapabilities {
    private Set<String> languages;
    /**
     * 能力分级（GO-003）：AST_HEURISTIC / TYPE_AWARE / SSA_AWARE。
     * 声明引擎真实的语义分析级别，UI 与结果解读按级别进行，未实现能力不得宣称高精度。
     */
    private String analysisLevel;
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
