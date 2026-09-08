package com.codeaudit.code_audit_backend.analysis.aimem;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

@Component
public class AiMemEngineProperties {

    @Value("${analysis.ai-mem.max-files:24}")
    private int maxFiles;

    @Value("${analysis.ai-mem.max-file-chars:2500}")
    private int maxFileChars;

    @Value("${analysis.ai-mem.max-findings:30}")
    private int maxFindings;

    @Value("${analysis.ai-mem.cli.enabled:false}")
    private boolean cliEnabled;

    @Value("${analysis.ai-mem.cli.command:}")
    private String cliCommand;

    @Value("${analysis.ai-mem.cli.arg-template:--project {project} --target {target} --out {out} --playbook {playbook}}")
    private String cliArgTemplate;

    @Value("${analysis.ai-mem.cli.timeout-seconds:1800}")
    private int cliTimeoutSeconds;

    @Value("${analysis.ai-mem.agent.enabled:true}")
    private boolean agentEnabled;

    @Value("${analysis.ai-mem.agent.max-turns:16}")
    private int agentMaxTurns;

    public int getMaxFiles() {
        return Math.max(1, Math.min(maxFiles, 80));
    }

    public int getMaxFileChars() {
        return Math.max(400, Math.min(maxFileChars, 12000));
    }

    public int getMaxFindings() {
        return Math.max(1, Math.min(maxFindings, 100));
    }

    public boolean isCliEnabled() {
        return cliEnabled && StringUtils.hasText(cliCommand);
    }

    public String getCliCommand() {
        return cliCommand == null ? "" : cliCommand.trim();
    }

    public String getCliArgTemplate() {
        return StringUtils.hasText(cliArgTemplate)
                ? cliArgTemplate.trim()
                : "--project {project} --target {target} --out {out} --playbook {playbook}";
    }

    public int getCliTimeoutSeconds() {
        return Math.max(30, Math.min(cliTimeoutSeconds, 7200));
    }

    public boolean isAgentEnabled() {
        return agentEnabled;
    }

    public int getAgentMaxTurns() {
        return Math.max(2, Math.min(agentMaxTurns, 32));
    }
}
