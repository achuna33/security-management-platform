package com.codeaudit.code_audit_backend.engine.install;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

@Component
@ConfigurationProperties(prefix = "engine.install")
public class EngineInstallProperties {

    /**
     * 安装命令能力总开关（关闭后管理端点拒绝生成、Agent 端点 503）。
     */
    private boolean enabled = true;

    /**
     * 引擎安装包分发目录（pack-engine-dist.sh 产物所在，含 index.json）。
     */
    private String distDir = "./engine-dist";

    /**
     * 安装命令默认有效期（分钟），生成时可覆盖，上限 {@link #maxTokenTtlMinutes}。
     */
    private int tokenTtlMinutes = 1440;

    private int maxTokenTtlMinutes = 10080;

    /**
     * 命令中 Server 地址的配置级覆盖（如 http://backend:8082）。为空时按
     * 请求推导（前端传入 > 请求 Host）。容器可达地址常与浏览器 origin 不同。
     */
    private String advertisedBaseUrl = "";

    /**
     * 单个安装包尺寸上限（字节，默认 1GiB），防误配目录拖垮内存/带宽。
     */
    private long maxPackageBytes = 1073741824L;

    /**
     * 目标容器内共享制品目录预期挂载点（bootstrap 检查可达性，不可达仅告警）。
     */
    private String artifactDir = "/app/uploads";

    /**
     * bootstrap 脚本模板（classpath 资源）。
     */
    private String bootstrapTemplate = "engine-install/bootstrap.sh.tpl";

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public String getDistDir() {
        return distDir == null ? "./engine-dist" : distDir;
    }

    public void setDistDir(String distDir) {
        this.distDir = distDir;
    }

    public int getTokenTtlMinutes() {
        return tokenTtlMinutes;
    }

    public void setTokenTtlMinutes(int tokenTtlMinutes) {
        this.tokenTtlMinutes = tokenTtlMinutes;
    }

    public int getMaxTokenTtlMinutes() {
        return maxTokenTtlMinutes;
    }

    public void setMaxTokenTtlMinutes(int maxTokenTtlMinutes) {
        this.maxTokenTtlMinutes = maxTokenTtlMinutes;
    }

    public String getAdvertisedBaseUrl() {
        return advertisedBaseUrl == null ? "" : advertisedBaseUrl.trim();
    }

    public void setAdvertisedBaseUrl(String advertisedBaseUrl) {
        this.advertisedBaseUrl = advertisedBaseUrl;
    }

    public long getMaxPackageBytes() {
        return maxPackageBytes;
    }

    public void setMaxPackageBytes(long maxPackageBytes) {
        this.maxPackageBytes = maxPackageBytes;
    }

    public String getArtifactDir() {
        return StringUtils.hasText(artifactDir) ? artifactDir : "/app/uploads";
    }

    public void setArtifactDir(String artifactDir) {
        this.artifactDir = artifactDir;
    }

    public String getBootstrapTemplate() {
        return bootstrapTemplate;
    }

    public void setBootstrapTemplate(String bootstrapTemplate) {
        this.bootstrapTemplate = bootstrapTemplate;
    }
}
