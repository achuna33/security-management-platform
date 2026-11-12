package com.codeaudit.code_audit_backend.analysis.worker;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.nio.file.Files;
import java.nio.file.Paths;

@Data
@Component
@ConfigurationProperties(prefix = "analysis.csharp.worker")
public class CsharpWorkerProperties {

    /** Enable local CLI worker (dotnet CsharpAnalysisWorker.dll analyze ...). */
    private boolean enabled = false;

    /** Executable, for example dotnet. */
    private String command = "dotnet";

    /** Path to published worker DLL or project that accepts analyze args. */
    private String scriptPath = "";

    /** Framework hint: auto, aspnet-core, webforms, classic-asp, classlib, none. */
    private String framework = "auto";

    private int timeoutSeconds = 300;

    private boolean httpEnabled = false;

    /** worker-v1 base URL, e.g. http://csharp-analysis-worker:18088 */
    private String httpBaseUrl = "";

    private String httpToken = "";

    private String httpAuthHeaderName = "X-Worker-Token";

    /**
     * 派发 endpoint 解析出口（引擎注册表动态路由）：Spring 注入；直接 new（测试）
     * 时为 null，回落静态行为。
     */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private WorkerEndpointResolver endpointResolver;

    private int httpConnectTimeoutMillis = 2000;

    private int httpReadTimeoutMillis = 600000;

    private int httpPollTimeoutSeconds = 900;

    private int httpPollIntervalMillis = 500;

    /** Fail-closed: worker failure does not complete as Java INTERNAL. */
    private boolean fallbackToCompat = false;

    public boolean localAvailable() {
        // 脚本文件必须真实存在：docker 部署下默认 script-path 指向容器外路径，
        // 仅凭配置非空会把死通道当可用兜底（每次回落必失败：Cannot find module）。
        return enabled && StringUtils.hasText(command) && StringUtils.hasText(scriptPath)
                && Files.isRegularFile(Paths.get(scriptPath));
    }

    public boolean remoteAvailable() {
        return httpEnabled && StringUtils.hasText(httpBaseUrl);
    }

    public String normalizedEndpoint() {
        String base = httpBaseUrl == null ? "" : httpBaseUrl.trim();
        while (base.endsWith("/")) {
            base = base.substring(0, base.length() - 1);
        }
        WorkerEndpointResolver resolver = endpointResolver;
        return resolver == null ? base : resolver.resolve("CSHARP_SAST", base);
    }
}
