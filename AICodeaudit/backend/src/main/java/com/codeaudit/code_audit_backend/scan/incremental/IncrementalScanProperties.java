package com.codeaudit.code_audit_backend.scan.incremental;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

@Data
@Component
@ConfigurationProperties(prefix = "scan.incremental")
public class IncrementalScanProperties {

    /** 是否启用增量扫描策略 */
    private boolean enabled = true;

    /** 上游调用者扩展深度（变更方法被谁调用） */
    private int impactCallerDepth = 3;

    /** 下游被调用者扩展深度（变更方法调用了谁） */
    private int impactCalleeDepth = 2;

    /**
     * 变更文件数超过此阈值时回退全量扫描。
     */
    private int maxChangedFilesForIncremental = 150;

    /**
     * 变更文件占比超过此值（0–1）时回退全量扫描。
     */
    private double maxChangeRatioForIncremental = 0.35;

    /** 制品内容 SHA-256 与基线完全一致时，直接复用基线扫描结果 */
    private boolean identicalArtifactFastPath = true;
}
