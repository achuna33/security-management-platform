package com.codeaudit.code_audit_backend.eventbus;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Redis Streams 事件总线配置（微服务改造 M0）。
 *
 * <p>默认 {@code enabled=false}：事件总线仅在显式开启时创建连接使用；
 * 关闭时后端行为与改造前完全一致（Redis 仅作为可选依赖存在，不连接）。
 */
@ConfigurationProperties(prefix = "audit.eventbus")
public class EventBusProperties {

    /** 是否启用事件总线（默认关闭，灰度开关，见总体设计方案 §7 M0 回滚方式）。 */
    private boolean enabled = false;

    /** 事件生产方服务名，写入信封 producer 字段。 */
    private String producer = "platform-core";

    /** Consumer Group 名（按消费服务命名）。 */
    private String consumerGroup = "backend";

    /** XREADGROUP BLOCK 时长（毫秒）；0=非阻塞读（默认，见 RedisStreamEventBus#poll 注释）。 */
    private long pollTimeoutMillis = 0;

    /** 单次 XREADGROUP 最大条数。 */
    private int pollMaxCount = 16;

    /** eventId 幂等去重键 TTL（秒），须大于最长重试窗口。 */
    private long dedupTtlSeconds = 7L * 24 * 3600;

    /**
     * 租约回收：pending 消息空闲超过该时长（毫秒）才可被其他消费者 XCLAIM 接管（默认 60s）。
     * 调参项，非灰度开关（feature-flags.md §5 边界）。
     */
    private long leaseMillis = 60_000L;

    /**
     * 租约回收扫描节奏（毫秒）：消费循环每隔该时长做一次 XPENDING+XCLAIM 接管扫描（默认 15s）。
     * 调参项，非灰度开关（feature-flags.md §5 边界）。
     */
    private long leaseRecoveryIntervalMillis = 15_000L;

    /**
     * M1 事件入口灰度：扫描任务受理时双写 evt.scan.requested（默认关）。
     * 仅在 {@code enabled=true}（事件总线存在）时有意义；发布为旁路，失败不影响主流程。
     */
    private boolean scanRequestedDualPublish = false;

    /**
     * M1 事件链生产侧补全：扫描成功终态双写 evt.scan.completed（默认关）。
     */
    private boolean scanCompletedDualPublish = false;

    /**
     * M3 生产侧事件链：漏洞台账状态确认为 confirmed 时双写 evt.finding.confirmed（默认关）。
     * 仅在 {@code enabled=true}（事件总线存在）时有意义；发布为旁路（afterCommit），失败不影响状态流转。
     */
    private boolean findingConfirmedDualPublish = false;

    /**
     * M2 生产侧事件链：AI 审计结论落库时双写 evt.audit.completed（默认关）。
     * 仅在 {@code enabled=true} 时有意义；发布为旁路，失败不影响审计主流程。
     */
    private boolean auditCompletedDualPublish = false;

    /**
     * M4 决策前置件（§6.4 平台代发口径）：SBOM 发布时双写 evt.sca.completed（默认关）。
     * 仅在 {@code enabled=true} 时有意义；发布为旁路，失败不影响 SBOM 主流程。
     */
    private boolean scaCompletedDualPublish = false;

    /**
     * M1 事件链生产侧补全：CI 制品上传入库成功时双写 evt.artifact.stored（默认关）。
     * 仅在 {@code enabled=true} 时有意义；发布为旁路，失败不影响制品入库主流程。
     */
    private boolean artifactStoredDualPublish = false;

    /**
     * 扫描事件按项目灰度百分比（0~100，默认 100 全量）。仅在双写开关开启后生效；
     * 同一 projectId 确定性路由（见 ScanEventRoutingPolicy）。
     */
    private int scanRoutingPercent = 100;

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public String getProducer() {
        return producer;
    }

    public void setProducer(String producer) {
        this.producer = producer;
    }

    public String getConsumerGroup() {
        return consumerGroup;
    }

    public void setConsumerGroup(String consumerGroup) {
        this.consumerGroup = consumerGroup;
    }

    public long getPollTimeoutMillis() {
        return pollTimeoutMillis;
    }

    public void setPollTimeoutMillis(long pollTimeoutMillis) {
        this.pollTimeoutMillis = pollTimeoutMillis;
    }

    public int getPollMaxCount() {
        return pollMaxCount;
    }

    public void setPollMaxCount(int pollMaxCount) {
        this.pollMaxCount = pollMaxCount;
    }

    public long getDedupTtlSeconds() {
        return dedupTtlSeconds;
    }

    public void setDedupTtlSeconds(long dedupTtlSeconds) {
        this.dedupTtlSeconds = dedupTtlSeconds;
    }

    public long getLeaseMillis() {
        return leaseMillis;
    }

    public void setLeaseMillis(long leaseMillis) {
        this.leaseMillis = leaseMillis;
    }

    public long getLeaseRecoveryIntervalMillis() {
        return leaseRecoveryIntervalMillis;
    }

    public void setLeaseRecoveryIntervalMillis(long leaseRecoveryIntervalMillis) {
        this.leaseRecoveryIntervalMillis = leaseRecoveryIntervalMillis;
    }

    public boolean isScanRequestedDualPublish() {
        return scanRequestedDualPublish;
    }

    public void setScanRequestedDualPublish(boolean scanRequestedDualPublish) {
        this.scanRequestedDualPublish = scanRequestedDualPublish;
    }

    public boolean isScanCompletedDualPublish() {
        return scanCompletedDualPublish;
    }

    public void setScanCompletedDualPublish(boolean scanCompletedDualPublish) {
        this.scanCompletedDualPublish = scanCompletedDualPublish;
    }

    public boolean isFindingConfirmedDualPublish() {
        return findingConfirmedDualPublish;
    }

    public void setFindingConfirmedDualPublish(boolean findingConfirmedDualPublish) {
        this.findingConfirmedDualPublish = findingConfirmedDualPublish;
    }

    public boolean isAuditCompletedDualPublish() {
        return auditCompletedDualPublish;
    }

    public void setAuditCompletedDualPublish(boolean auditCompletedDualPublish) {
        this.auditCompletedDualPublish = auditCompletedDualPublish;
    }

    public boolean isScaCompletedDualPublish() {
        return scaCompletedDualPublish;
    }

    public void setScaCompletedDualPublish(boolean scaCompletedDualPublish) {
        this.scaCompletedDualPublish = scaCompletedDualPublish;
    }

    public boolean isArtifactStoredDualPublish() {
        return artifactStoredDualPublish;
    }

    public void setArtifactStoredDualPublish(boolean artifactStoredDualPublish) {
        this.artifactStoredDualPublish = artifactStoredDualPublish;
    }

    public int getScanRoutingPercent() {
        return scanRoutingPercent;
    }

    public void setScanRoutingPercent(int scanRoutingPercent) {
        this.scanRoutingPercent = scanRoutingPercent;
    }
}
