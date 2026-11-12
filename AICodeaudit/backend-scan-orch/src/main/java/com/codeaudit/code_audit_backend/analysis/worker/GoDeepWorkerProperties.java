package com.codeaudit.code_audit_backend.analysis.worker;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

@Data
@Component
@ConfigurationProperties(prefix = "analysis.go-deep.worker")
public class GoDeepWorkerProperties {

    private boolean enabled = false;
    private String endpoint = "";
    private String apiKey = "";
    private String authHeaderName = "X-Worker-Token";

    /**
     * 派发 endpoint 解析出口（引擎注册表动态路由）：Spring 注入；直接 new（测试）
     * 时为 null，回落静态行为。
     */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private WorkerEndpointResolver endpointResolver;
    private int connectTimeoutMillis = 3000;
    private int readTimeoutMillis = 60000;
    /**
     * ast-dump 同步端点独立超时（与 analysis-runs 的 60s 长轮询配置解耦，
     * 避免 Worker 假死时把前端树选中挂住一分钟）。
     */
    private int astDumpConnectTimeoutMillis = 3000;
    private int astDumpReadTimeoutMillis = 10000;
    private int pollIntervalMillis = 1500;
    private int pollTimeoutSeconds = 3600;
    private boolean fallbackToDetector = false;
    private boolean includeTests = false;
    private boolean includeGenerated = false;
    private int maxCallDepth = 12;
    private int maxPathsPerFinding = 20;

    public boolean remoteAvailable() {
        return enabled && StringUtils.hasText(endpoint);
    }

    public String normalizedEndpoint() {
        if (!StringUtils.hasText(endpoint)) {
            return "";
        }
        String base = endpoint.trim().replaceAll("/+$", "");
        WorkerEndpointResolver resolver = endpointResolver;
        return resolver == null ? base : resolver.resolve("GO_DEEP", base);
    }
}
