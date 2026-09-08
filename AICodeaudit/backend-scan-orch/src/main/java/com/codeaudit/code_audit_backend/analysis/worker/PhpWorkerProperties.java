package com.codeaudit.code_audit_backend.analysis.worker;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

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

    public boolean localAvailable() {
        return enabled && StringUtils.hasText(command) && StringUtils.hasText(scriptPath);
    }
}
