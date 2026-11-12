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

/**
 * 扫描引擎安装命令：页面按引擎生成一次性安装命令，容器内执行 bootstrap 后
 * 从 Server 下载引擎安装包并回传安装结果。一条命令 = 一条独立记录（审计线索）。
 */
@Entity
@Table(
        name = "engine_install_command",
        uniqueConstraints = @UniqueConstraint(name = "uk_engine_install_token", columnNames = "token"),
        indexes = {
                @Index(name = "idx_engine_install_engine_status", columnList = "engine_code, status"),
                @Index(name = "idx_engine_install_created_at", columnList = "created_at")
        }
)
public class EngineInstallCommand {

    public static final String STATUS_CREATED = "CREATED";
    public static final String STATUS_DOWNLOADING = "DOWNLOADING";
    public static final String STATUS_INSTALLING = "INSTALLING";
    public static final String STATUS_SUCCEEDED = "SUCCEEDED";
    public static final String STATUS_FAILED = "FAILED";
    public static final String STATUS_EXPIRED = "EXPIRED";
    public static final String STATUS_REVOKED = "REVOKED";

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    /** 一次性安装 token（base64url，随命令下发；明文存库以支持记录页再次复制命令）。 */
    @Column(nullable = false, length = 64)
    private String token;

    @Column(name = "engine_code", nullable = false, length = 64)
    private String engineCode;

    /** 命令中渲染的 Server 基地址（容器可达地址，可能与浏览器 origin 不同）。 */
    @Column(name = "server_base_url", nullable = false, length = 256)
    private String serverBaseUrl;

    /** 安装端口覆盖（空 = 引擎默认端口）。 */
    @Column(name = "port_override")
    private Integer portOverride;

    @Column(nullable = false, length = 32)
    private String status = STATUS_CREATED;

    /** 安装时下发给该实例的心跳绑定密钥（X-Heartbeat-Instance-Secret），防伪造心跳劫持路由。 */
    @Column(name = "instance_secret", nullable = false, length = 128)
    private String instanceSecret;

    @Column(name = "expires_at", nullable = false)
    private Instant expiresAt;

    @Column(name = "created_by", length = 64)
    private String createdBy;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "executed_at")
    private Instant executedAt;

    @Column(name = "executed_hostname", length = 128)
    private String executedHostname;

    @Column(name = "executed_ip", length = 64)
    private String executedIp;

    @Column(name = "executed_port")
    private Integer executedPort;

    /** 安装成功后回填的实例键（hostname:port），与 engine_instance.instance_key 对齐。 */
    @Column(name = "bound_instance_key", length = 128)
    private String boundInstanceKey;

    /** 心跳侧是否已完成实例绑定（绑定后引擎实例持有 install_secret，命令不再参与匹配）。 */
    @Column(nullable = false)
    private Boolean bound = Boolean.FALSE;

    /** 目标容器内共享制品目录（如 /app/uploads）是否可达：不可达则仅纳管监控、不参与任务路由。 */
    @Column(name = "artifact_accessible")
    private Boolean artifactAccessible;

    @Column(name = "package_version", length = 64)
    private String packageVersion;

    @Column(name = "result_message", length = 1024)
    private String resultMessage;

    @Column(name = "log_excerpt", length = 2048)
    private String logExcerpt;

    public Long getId() {
        return id;
    }

    public void setId(Long id) {
        this.id = id;
    }

    public String getToken() {
        return token;
    }

    public void setToken(String token) {
        this.token = token;
    }

    public String getEngineCode() {
        return engineCode;
    }

    public void setEngineCode(String engineCode) {
        this.engineCode = engineCode;
    }

    public String getServerBaseUrl() {
        return serverBaseUrl;
    }

    public void setServerBaseUrl(String serverBaseUrl) {
        this.serverBaseUrl = serverBaseUrl;
    }

    public Integer getPortOverride() {
        return portOverride;
    }

    public void setPortOverride(Integer portOverride) {
        this.portOverride = portOverride;
    }

    public String getStatus() {
        return status;
    }

    public void setStatus(String status) {
        this.status = status;
    }

    public String getInstanceSecret() {
        return instanceSecret;
    }

    public void setInstanceSecret(String instanceSecret) {
        this.instanceSecret = instanceSecret;
    }

    public Instant getExpiresAt() {
        return expiresAt;
    }

    public void setExpiresAt(Instant expiresAt) {
        this.expiresAt = expiresAt;
    }

    public String getCreatedBy() {
        return createdBy;
    }

    public void setCreatedBy(String createdBy) {
        this.createdBy = createdBy;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(Instant createdAt) {
        this.createdAt = createdAt;
    }

    public Instant getExecutedAt() {
        return executedAt;
    }

    public void setExecutedAt(Instant executedAt) {
        this.executedAt = executedAt;
    }

    public String getExecutedHostname() {
        return executedHostname;
    }

    public void setExecutedHostname(String executedHostname) {
        this.executedHostname = executedHostname;
    }

    public String getExecutedIp() {
        return executedIp;
    }

    public void setExecutedIp(String executedIp) {
        this.executedIp = executedIp;
    }

    public Integer getExecutedPort() {
        return executedPort;
    }

    public void setExecutedPort(Integer executedPort) {
        this.executedPort = executedPort;
    }

    public String getBoundInstanceKey() {
        return boundInstanceKey;
    }

    public void setBoundInstanceKey(String boundInstanceKey) {
        this.boundInstanceKey = boundInstanceKey;
    }

    public Boolean getBound() {
        return bound;
    }

    public void setBound(Boolean bound) {
        this.bound = bound;
    }

    public Boolean getArtifactAccessible() {
        return artifactAccessible;
    }

    public void setArtifactAccessible(Boolean artifactAccessible) {
        this.artifactAccessible = artifactAccessible;
    }

    public String getPackageVersion() {
        return packageVersion;
    }

    public void setPackageVersion(String packageVersion) {
        this.packageVersion = packageVersion;
    }

    public String getResultMessage() {
        return resultMessage;
    }

    public void setResultMessage(String resultMessage) {
        this.resultMessage = resultMessage;
    }

    public String getLogExcerpt() {
        return logExcerpt;
    }

    public void setLogExcerpt(String logExcerpt) {
        this.logExcerpt = logExcerpt;
    }
}
