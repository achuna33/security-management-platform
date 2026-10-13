package com.codeaudit.code_audit_backend.model;

import javax.persistence.Column;
import javax.persistence.Entity;
import javax.persistence.GeneratedValue;
import javax.persistence.GenerationType;
import javax.persistence.Id;
import javax.persistence.Index;
import javax.persistence.PrePersist;
import javax.persistence.PreUpdate;
import javax.persistence.Table;
import java.time.Instant;

/**
 * 运维告警记录（P2 告警接线）：一条记录对应一个规则维度的一次触发-恢复生命周期，
 * dedupKey 在 firing 期间幂等（重启重载、双副本条件更新兜底均依赖它）。
 */
@Entity
@Table(
        name = "alert_record",
        indexes = {
                @Index(name = "idx_alert_record_status_first", columnList = "status,first_triggered_at"),
                @Index(name = "idx_alert_record_resolved", columnList = "resolved_at")
        })
public class AlertRecord {

    public static final String STATUS_FIRING = "FIRING";
    public static final String STATUS_RESOLVED = "RESOLVED";

    public static final String SEVERITY_CRITICAL = "critical";
    public static final String SEVERITY_WARNING = "warning";
    public static final String SEVERITY_INFO = "info";

    public static final String RULE_FALLBACK_RATE = "fallback_rate";
    public static final String RULE_ENGINE_QUEUE_DEPTH = "engine_queue_depth";
    public static final String RULE_ENGINE_OFFLINE = "engine_offline";
    /** TODO-121 S5b：补码对账——模型点名未送达但制品内存在的送码链路缺口（一次性信号，非防抖规则）。 */
    public static final String RULE_SUPPLY_GAP_FILE_PRESENT = "supply_gap_file_present";
    /** TODO-128 L1：内容库导入失败——blob 连通断/配置错导致制品导入 FAILED，回灌 READY 即恢复。 */
    public static final String RULE_CODESTORE_IMPORT_FAILED = "codestore_import_failed";

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "rule_key", nullable = false, length = 64)
    private String ruleKey;

    @Column(name = "dedup_key", nullable = false, length = 128)
    private String dedupKey;

    /** {"engineCode":..,"instanceKey":..} */
    @Column(name = "dimension_json", length = 512)
    private String dimensionJson;

    @Column(nullable = false, length = 16)
    private String severity;

    @Column(nullable = false, length = 16)
    private String status;

    @Column(name = "metric_name", length = 64)
    private String metricName;

    @Column(name = "metric_value")
    private Double metricValue;

    @Column(name = "threshold_value")
    private Double thresholdValue;

    /** 规则摘要（R1 的降级原因分组、R2 的持续分钟数等）。 */
    @Column(name = "window_summary_json", length = 1024)
    private String windowSummaryJson;

    @Column(name = "first_triggered_at", nullable = false)
    private Instant firstTriggeredAt;

    @Column(name = "last_notified_at")
    private Instant lastNotifiedAt;

    @Column(name = "resolved_at")
    private Instant resolvedAt;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    @PrePersist
    public void prePersist() {
        Instant now = Instant.now();
        if (createdAt == null) {
            createdAt = now;
        }
        updatedAt = now;
    }

    @PreUpdate
    public void preUpdate() {
        updatedAt = Instant.now();
    }

    public Long getId() {
        return id;
    }

    public void setId(Long id) {
        this.id = id;
    }

    public String getRuleKey() {
        return ruleKey;
    }

    public void setRuleKey(String ruleKey) {
        this.ruleKey = ruleKey;
    }

    public String getDedupKey() {
        return dedupKey;
    }

    public void setDedupKey(String dedupKey) {
        this.dedupKey = dedupKey;
    }

    public String getDimensionJson() {
        return dimensionJson;
    }

    public void setDimensionJson(String dimensionJson) {
        this.dimensionJson = dimensionJson;
    }

    public String getSeverity() {
        return severity;
    }

    public void setSeverity(String severity) {
        this.severity = severity;
    }

    public String getStatus() {
        return status;
    }

    public void setStatus(String status) {
        this.status = status;
    }

    public String getMetricName() {
        return metricName;
    }

    public void setMetricName(String metricName) {
        this.metricName = metricName;
    }

    public Double getMetricValue() {
        return metricValue;
    }

    public void setMetricValue(Double metricValue) {
        this.metricValue = metricValue;
    }

    public Double getThresholdValue() {
        return thresholdValue;
    }

    public void setThresholdValue(Double thresholdValue) {
        this.thresholdValue = thresholdValue;
    }

    public String getWindowSummaryJson() {
        return windowSummaryJson;
    }

    public void setWindowSummaryJson(String windowSummaryJson) {
        this.windowSummaryJson = windowSummaryJson;
    }

    public Instant getFirstTriggeredAt() {
        return firstTriggeredAt;
    }

    public void setFirstTriggeredAt(Instant firstTriggeredAt) {
        this.firstTriggeredAt = firstTriggeredAt;
    }

    public Instant getLastNotifiedAt() {
        return lastNotifiedAt;
    }

    public void setLastNotifiedAt(Instant lastNotifiedAt) {
        this.lastNotifiedAt = lastNotifiedAt;
    }

    public Instant getResolvedAt() {
        return resolvedAt;
    }

    public void setResolvedAt(Instant resolvedAt) {
        this.resolvedAt = resolvedAt;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(Instant createdAt) {
        this.createdAt = createdAt;
    }

    public Instant getUpdatedAt() {
        return updatedAt;
    }

    public void setUpdatedAt(Instant updatedAt) {
        this.updatedAt = updatedAt;
    }
}
