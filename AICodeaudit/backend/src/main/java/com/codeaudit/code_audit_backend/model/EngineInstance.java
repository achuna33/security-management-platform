package com.codeaudit.code_audit_backend.model;

import javax.persistence.Column;
import javax.persistence.Entity;
import javax.persistence.GeneratedValue;
import javax.persistence.GenerationType;
import javax.persistence.Id;
import javax.persistence.Index;
import javax.persistence.Table;
import javax.persistence.UniqueConstraint;
import java.time.Instant;

@Entity
@Table(
        name = "engine_instance",
        uniqueConstraints = @UniqueConstraint(name = "uk_engine_instance", columnNames = {"engine_code", "instance_key"}),
        indexes = @Index(name = "idx_engine_last_heartbeat", columnList = "last_heartbeat_at")
)
public class EngineInstance {

    public static final String STATUS_ONLINE = "ONLINE";
    public static final String STATUS_OFFLINE = "OFFLINE";
    public static final String REASON_TIMEOUT = "HEARTBEAT_TIMEOUT";
    public static final String REASON_SHUTDOWN = "GRACEFUL_SHUTDOWN";

    /** 注册来源：安装命令接入（可被路由信任）/ 静态心跳注册（仅监控展示）。 */
    public static final String PROVENANCE_INSTALL = "INSTALL_COMMAND";
    public static final String PROVENANCE_STATIC = "STATIC_HEARTBEAT";

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "engine_code", nullable = false, length = 64)
    private String engineCode;

    @Column(name = "instance_key", nullable = false, length = 128)
    private String instanceKey;

    @Column(name = "boot_id", length = 64)
    private String bootId;

    @Column(length = 128)
    private String hostname;

    private Integer port;

    @Column(name = "source_ip", length = 64)
    private String sourceIp;

    @Column(name = "advertised_url", length = 256)
    private String advertisedUrl;

    @Column(name = "engine_version", length = 64)
    private String engineVersion;

    @Column(name = "contract_version", length = 32)
    private String contractVersion;

    @Column(name = "max_concurrency")
    private Integer maxConcurrency;

    @Column(name = "active_runs")
    private Integer activeRuns;

    @Column(name = "queue_depth")
    private Integer queueDepth;

    @Column(nullable = false, length = 16)
    private String status = STATUS_ONLINE;

    @Column(name = "offline_reason", length = 64)
    private String offlineReason;

    /** 最近一次心跳携带的 meta（JSON，含心跳通道健康统计 hbFailsStreak/hbFailsTotal/hbLastOkEpochMs）。 */
    @Column(name = "meta_json", length = 1024)
    private String metaJson;

    /** 注册来源（INSTALL_COMMAND/STATIC_HEARTBEAT），默认静态心跳。 */
    @Column(name = "provenance", length = 32)
    private String provenance = PROVENANCE_STATIC;

    /**
     * 安装命令下发的实例密钥：非空时心跳必须携带匹配的 X-Heartbeat-Instance-Secret，
     * 否则拒绝（防伪造心跳冒充已安装实例劫持任务路由，ADR-8）。
     */
    @Column(name = "install_secret", length = 128)
    private String installSecret;

    /** 安装时上报的共享制品目录可达性（不可达 = 仅监控，不参与任务路由）。 */
    @Column(name = "artifact_accessible")
    private Boolean artifactAccessible;

    @Column(name = "first_seen_at")
    private Instant firstSeenAt;

    @Column(name = "last_heartbeat_at")
    private Instant lastHeartbeatAt;

    @Column(name = "started_at")
    private Instant startedAt;

    @Column(name = "last_offline_at")
    private Instant lastOfflineAt;

    public Long getId() {
        return id;
    }

    public void setId(Long id) {
        this.id = id;
    }

    public String getEngineCode() {
        return engineCode;
    }

    public void setEngineCode(String engineCode) {
        this.engineCode = engineCode;
    }

    public String getInstanceKey() {
        return instanceKey;
    }

    public void setInstanceKey(String instanceKey) {
        this.instanceKey = instanceKey;
    }

    public String getBootId() {
        return bootId;
    }

    public void setBootId(String bootId) {
        this.bootId = bootId;
    }

    public String getHostname() {
        return hostname;
    }

    public void setHostname(String hostname) {
        this.hostname = hostname;
    }

    public Integer getPort() {
        return port;
    }

    public void setPort(Integer port) {
        this.port = port;
    }

    public String getSourceIp() {
        return sourceIp;
    }

    public void setSourceIp(String sourceIp) {
        this.sourceIp = sourceIp;
    }

    public String getAdvertisedUrl() {
        return advertisedUrl;
    }

    public void setAdvertisedUrl(String advertisedUrl) {
        this.advertisedUrl = advertisedUrl;
    }

    public String getEngineVersion() {
        return engineVersion;
    }

    public void setEngineVersion(String engineVersion) {
        this.engineVersion = engineVersion;
    }

    public String getContractVersion() {
        return contractVersion;
    }

    public void setContractVersion(String contractVersion) {
        this.contractVersion = contractVersion;
    }

    public Integer getMaxConcurrency() {
        return maxConcurrency;
    }

    public void setMaxConcurrency(Integer maxConcurrency) {
        this.maxConcurrency = maxConcurrency;
    }

    public Integer getActiveRuns() {
        return activeRuns;
    }

    public void setActiveRuns(Integer activeRuns) {
        this.activeRuns = activeRuns;
    }

    public Integer getQueueDepth() {
        return queueDepth;
    }

    public void setQueueDepth(Integer queueDepth) {
        this.queueDepth = queueDepth;
    }

    public String getStatus() {
        return status;
    }

    public void setStatus(String status) {
        this.status = status;
    }

    public String getOfflineReason() {
        return offlineReason;
    }

    public void setOfflineReason(String offlineReason) {
        this.offlineReason = offlineReason;
    }

    public String getMetaJson() {
        return metaJson;
    }

    public void setMetaJson(String metaJson) {
        this.metaJson = metaJson;
    }

    public String getProvenance() {
        return provenance;
    }

    public void setProvenance(String provenance) {
        this.provenance = provenance;
    }

    public String getInstallSecret() {
        return installSecret;
    }

    public void setInstallSecret(String installSecret) {
        this.installSecret = installSecret;
    }

    public Boolean getArtifactAccessible() {
        return artifactAccessible;
    }

    public void setArtifactAccessible(Boolean artifactAccessible) {
        this.artifactAccessible = artifactAccessible;
    }

    public Instant getFirstSeenAt() {
        return firstSeenAt;
    }

    public void setFirstSeenAt(Instant firstSeenAt) {
        this.firstSeenAt = firstSeenAt;
    }

    public Instant getLastHeartbeatAt() {
        return lastHeartbeatAt;
    }

    public void setLastHeartbeatAt(Instant lastHeartbeatAt) {
        this.lastHeartbeatAt = lastHeartbeatAt;
    }

    public Instant getStartedAt() {
        return startedAt;
    }

    public void setStartedAt(Instant startedAt) {
        this.startedAt = startedAt;
    }

    public Instant getLastOfflineAt() {
        return lastOfflineAt;
    }

    public void setLastOfflineAt(Instant lastOfflineAt) {
        this.lastOfflineAt = lastOfflineAt;
    }
}
