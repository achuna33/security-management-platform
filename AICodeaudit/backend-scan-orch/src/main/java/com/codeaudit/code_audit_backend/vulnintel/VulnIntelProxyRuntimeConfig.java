package com.codeaudit.code_audit_backend.vulnintel;

import lombok.Getter;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.List;

/**
 * 漏洞库 OSV 同步出站 HTTP 代理（可经设置页持久化覆盖）。
 */
@Component
@Getter
public class VulnIntelProxyRuntimeConfig {

    private volatile boolean ignoreSystemProxy;
    private volatile boolean proxyEnabled;
    private volatile String proxyHost = "";
    private volatile int proxyPort;
    private volatile String proxyUsername = "";
    private volatile String proxyPassword = "";

    public VulnIntelProxyRuntimeConfig(
            @Value("${vuln.intel.sync.ignore-system-proxy:true}") boolean ignoreSystemProxy,
            @Value("${vuln.intel.sync.proxy.enabled:false}") boolean proxyEnabled,
            @Value("${vuln.intel.sync.proxy.host:}") String proxyHost,
            @Value("${vuln.intel.sync.proxy.port:0}") int proxyPort) {
        this.ignoreSystemProxy = ignoreSystemProxy;
        this.proxyEnabled = proxyEnabled;
        if (StringUtils.hasText(proxyHost)) {
            this.proxyHost = proxyHost.trim();
        }
        this.proxyPort = Math.max(proxyPort, 0);
    }

    public void apply(boolean ignoreSystemProxy, boolean proxyEnabled, String proxyHost, int proxyPort,
                      String proxyUsername, String proxyPassword, boolean updatePassword) {
        this.ignoreSystemProxy = ignoreSystemProxy;
        this.proxyEnabled = proxyEnabled;
        this.proxyHost = proxyHost != null ? proxyHost.trim() : "";
        this.proxyPort = Math.max(proxyPort, 0);
        this.proxyUsername = proxyUsername != null ? proxyUsername.trim() : "";
        if (updatePassword) {
            this.proxyPassword = proxyPassword != null ? proxyPassword : "";
        }
    }

    public boolean isProxyPasswordConfigured() {
        return StringUtils.hasText(proxyPassword);
    }

    public boolean hasUsableCustomProxy() {
        return proxyEnabled && StringUtils.hasText(proxyHost) && proxyPort > 0 && proxyPort <= 65535;
    }

    public List<String> toWorkerJvmArgs() {
        List<String> args = new ArrayList<String>();
        if (ignoreSystemProxy && !hasUsableCustomProxy()) {
            args.add("-Djava.net.useSystemProxies=false");
            args.add("-Dhttp.proxyHost=");
            args.add("-Dhttps.proxyHost=");
            args.add("-DsocksProxyHost=");
        }
        if (hasUsableCustomProxy()) {
            args.add("-Djava.net.useSystemProxies=false");
            args.add("-Dhttp.proxyHost=" + proxyHost);
            args.add("-Dhttp.proxyPort=" + proxyPort);
            args.add("-Dhttps.proxyHost=" + proxyHost);
            args.add("-Dhttps.proxyPort=" + proxyPort);
            if (StringUtils.hasText(proxyUsername)) {
                args.add("-Dhttp.proxyUser=" + proxyUsername);
                args.add("-Dhttps.proxyUser=" + proxyUsername);
            }
            if (StringUtils.hasText(proxyPassword)) {
                args.add("-Dhttp.proxyPassword=" + proxyPassword);
                args.add("-Dhttps.proxyPassword=" + proxyPassword);
            }
        }
        return args;
    }
}
