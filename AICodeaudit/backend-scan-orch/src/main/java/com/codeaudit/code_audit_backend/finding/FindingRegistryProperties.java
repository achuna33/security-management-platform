package com.codeaudit.code_audit_backend.finding;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

@Data
@Component
@ConfigurationProperties(prefix = "finding")
public class FindingRegistryProperties {

    /** 是否启用项目级漏洞台账 */
    private boolean registryEnabled = true;

    /** 扫描落库后是否执行 merge */
    private boolean mergeOnPersist = true;

    /** 已修复项再现时是否自动重新打开 */
    private boolean regressionReopenOnFixed = true;

    /** 误报项再现时是否重新打开（默认保持误报） */
    private boolean regressionReopenFalsePositive = false;

    /** 本次扫描未出现的 open/confirmed 项是否自动标记为疑似已修复 */
    private boolean autoCloseEnabled = true;

    /** 启动时是否回填历史数据 */
    private boolean backfillOnStartup = false;

    /** 自动关闭是否需人工复核（true=标记 pending_code_fixed） */
    private boolean autoCloseReviewRequired = true;

    /** 连续多少次同范围完整扫描未命中后才允许自动确认为 fixed；0 表示永远只进入疑似已修复 */
    private int autoVerifyFixedAfterAbsentScans = 0;

    /** AI 审计完成后是否自动应用建议状态 */
    private boolean aiAutoApplySuggestion = false;

    /** AI 建议映射规则文件 */
    private String aiSuggestionMapping = "finding-ai-mapping.json";

    /** SLA 逾期扫描 cron */
    private String slaScanCron = "0 0 8 * * ?";
}
