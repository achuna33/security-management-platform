package com.codeaudit.code_audit_backend.analysis.worker;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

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

    private int httpConnectTimeoutMillis = 2000;

    private int httpReadTimeoutMillis = 600000;

    private int httpPollTimeoutSeconds = 900;

    private int httpPollIntervalMillis = 500;

    /** Fail-closed: worker failure does not complete as Java INTERNAL. */
    private boolean fallbackToCompat = false;

    public boolean localAvailable() {
        return enabled && StringUtils.hasText(command) && StringUtils.hasText(scriptPath);
    }

    public boolean remoteAvailable() {
        return httpEnabled && StringUtils.hasText(httpBaseUrl);
    }

    public String normalizedEndpoint() {
        String base = httpBaseUrl == null ? "" : httpBaseUrl.trim();
        while (base.endsWith("/")) {
            base = base.substring(0, base.length() - 1);
        }
        return base;
    }
}
