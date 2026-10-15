package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.scan.incremental.ScanOptions;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 依赖代码进分析由「SAST 与 AI 分析依赖代码」（analyzeDependencyCode）单独决定，
 * 与组件漏洞扫描（SCA）相互独立；旧 scanDependencies 字段不再参与判定；
 * 旧任务 JSON 无 analyzeDependencyCode 按关闭。
 */
class DependencyScanPolicyTest {

    @Test
    void analyzeSwitchAloneDrivesDependencyCodeAnalysis() {
        ProjectConfig analyzeOn = new ProjectConfig();
        analyzeOn.setAnalyzeDependencyCode(true);
        assertTrue(DependencyScanPolicy.includesDependencyCode(analyzeOn));

        ProjectConfig analyzeOff = new ProjectConfig();
        analyzeOff.setScanComponentVulnerabilities(true);
        analyzeOff.setAnalyzeDependencyCode(false);
        assertFalse(DependencyScanPolicy.includesDependencyCode(analyzeOff));

        // SCA 与分析开关组合互不干扰
        ProjectConfig bothOn = new ProjectConfig();
        bothOn.setScanComponentVulnerabilities(true);
        bothOn.setAnalyzeDependencyCode(true);
        assertTrue(DependencyScanPolicy.includesDependencyCode(bothOn));

        ProjectConfig scaOffAnalyzeOn = new ProjectConfig();
        scaOffAnalyzeOn.setScanComponentVulnerabilities(false);
        scaOffAnalyzeOn.setAnalyzeDependencyCode(true);
        assertTrue(DependencyScanPolicy.includesDependencyCode(scaOffAnalyzeOn));
    }

    @Test
    void legacyScanDependenciesFieldNoLongerDrivesDecision() {
        ProjectConfig config = new ProjectConfig();
        config.setScanDependencies(true);
        config.setAnalyzeDependencyCode(false);
        assertFalse(DependencyScanPolicy.includesDependencyCode(config));

        ScanOptions legacy = new ScanOptions();
        legacy.setScanDependencies(true);
        legacy.setScanComponentVulnerabilities(true);
        assertFalse(DependencyScanPolicy.includesDependencyCode(legacy, config));
    }

    @Test
    void optionsTakePrecedenceOverConfigAndMissingFieldMeansDisabled() {
        ProjectConfig config = new ProjectConfig();
        config.setAnalyzeDependencyCode(true);

        ScanOptions analyzeOn = new ScanOptions();
        analyzeOn.setAnalyzeDependencyCode(true);
        assertTrue(DependencyScanPolicy.includesDependencyCode(analyzeOn, config));

        ScanOptions analyzeOff = new ScanOptions();
        analyzeOff.setAnalyzeDependencyCode(false);
        assertFalse(DependencyScanPolicy.includesDependencyCode(analyzeOff, config));

        // 旧任务 JSON 无 analyzeDependencyCode → 按关闭（保守），回退项目配置
        ScanOptions legacyJson = new ScanOptions();
        legacyJson.setScanComponentVulnerabilities(true);
        assertTrue(DependencyScanPolicy.includesDependencyCode(legacyJson, config));
        assertFalse(DependencyScanPolicy.includesDependencyCode(legacyJson, null));
    }

    @Test
    void disabledDependencyCodeLimitsReaderToOuterArchive() {
        assertEquals(1, DependencyScanPolicy.effectiveArchiveDepth(3, false));
        assertEquals(3, DependencyScanPolicy.effectiveArchiveDepth(3, true));
    }
}
