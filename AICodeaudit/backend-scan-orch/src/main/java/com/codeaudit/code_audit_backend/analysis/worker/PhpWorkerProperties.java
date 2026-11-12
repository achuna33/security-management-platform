package com.codeaudit.code_audit_backend.analysis.worker;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.nio.file.Files;
import java.nio.file.Paths;

@Data
@Component
@ConfigurationProperties(prefix = "analysis.php.worker")
public class PhpWorkerProperties {

    /** Enable the local PHP AST facts worker. Disabled until runtime has PHP and Composer. */
    private boolean enabled = false;

    /** PHP executable, for example php or /usr/bin/php. */
    private String command = "php";

    /** Worker CLI path, for example /opt/aicodeaudit/php-analysis-worker/bin/php-analyze. */
    private String scriptPath = "";

    /** Worker project framework hint: auto, laravel, thinkphp, symfony, yii, none. */
    private String framework = "auto";

    private int timeoutSeconds = 300;

    // ---- HTTP 承载（worker-v2 契约）----

    /** 是否启用 HTTP worker（独立于 CLI 本地模式）。 */
    private boolean httpEnabled = false;

    /** M-P3③：worker-v2 facts 分片输出协商（大项目按文件组分片，客户端逐片合并）。 */
    private boolean factsSharding = true;

    /**
     * ThinkPHP 调度器 gadget 签名（CVE-2018-20062 形态）。
     * 属性类字段默认 false；application 出厂 {@code true}。须写入 PHP 子进程 env
     * {@code ANALYSIS_PHP_WORKER_FRAMEWORK_CVE_ENABLED}。
     */
    private boolean frameworkCveEnabled = false;

    /** worker-v2 base URL，如 http://php-analysis-worker:18087。 */
    private String httpBaseUrl = "";

    /** worker-v2 X-Worker-Token；为空时仅适用于本地开发。 */
    private String httpToken = "";

    /** worker-v2 鉴权头名称。 */
    private String httpAuthHeaderName = "X-Worker-Token";

    /**
     * 派发 endpoint 解析出口（引擎注册表动态路由）：Spring 注入；直接 new（测试）
     * 时为 null，回落静态行为。
     */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private WorkerEndpointResolver endpointResolver;

    private int httpConnectTimeoutMillis = 2000;

    /** 单次 HTTP 读超时（分析在提交请求内同步执行，需覆盖扫描时长）。 */
    private int httpReadTimeoutMillis = 600000;

    /** analyzeRemote 轮询总超时（秒）。 */
    private int httpPollTimeoutSeconds = 900;

    private int httpPollIntervalMillis = 500;

    public boolean localAvailable() {
        // 脚本文件必须真实存在：docker 部署下默认 script-path 指向容器外路径，
        // 仅凭配置非空会把死通道当可用兜底（每次回落必失败：Cannot find module）。
        return enabled && StringUtils.hasText(command) && StringUtils.hasText(scriptPath)
                && Files.isRegularFile(Paths.get(scriptPath));
    }

    public boolean remoteAvailable() {
        return httpEnabled && StringUtils.hasText(httpBaseUrl);
    }

    /** 去尾部斜杠后的 endpoint 前缀。 */
    public String normalizedEndpoint() {
        String base = httpBaseUrl == null ? "" : httpBaseUrl.trim();
        while (base.endsWith("/")) {
            base = base.substring(0, base.length() - 1);
        }
        WorkerEndpointResolver resolver = endpointResolver;
        return resolver == null ? base : resolver.resolve("PHP_SAST", base);
    }
}
