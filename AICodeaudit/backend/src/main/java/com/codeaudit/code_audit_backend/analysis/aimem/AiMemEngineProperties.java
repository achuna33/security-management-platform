package com.codeaudit.code_audit_backend.analysis.aimem;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

@Component
public class AiMemEngineProperties {

    @Value("${analysis.ai-mem.max-files:40}")
    private int maxFiles;

    @Value("${analysis.ai-mem.max-file-chars:5000}")
    private int maxFileChars;

    @Value("${analysis.ai-mem.max-findings:200}")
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

    @Value("${analysis.ai-mem.agent.max-turns:48}")
    private int agentMaxTurns;

    /** Maximum number of bounded source shards used by the no-tools compatibility path. */
    @Value("${analysis.ai-mem.oneshot.max-shards:8}")
    private int oneShotMaxShards;

    @Value("${analysis.ai-mem.cli.args:}")
    private String cliArgs;

    @Value("${analysis.ai-mem.async-executor.enabled:true}")
    private boolean asyncExecutorEnabled;

    @Value("${analysis.ai-mem.concurrency:2}")
    private int concurrency;

    @Value("${analysis.ai-mem.queue-capacity:16}")
    private int queueCapacity;

    @Value("${analysis.ai-mem.run-timeout-seconds:3600}")
    private int runTimeoutSeconds;

    @Value("${analysis.ai-mem.max-tokens-per-run:2000000}")
    private long maxTokensPerRun;

    @Value("${analysis.ai-mem.result-ttl-seconds:1800}")
    private int resultTtlSeconds;

    @Value("${analysis.ai-mem.max-completed-results:200}")
    private int maxCompletedResults;

    @Value("${analysis.ai-mem.shutdown-drain-seconds:30}")
    private int shutdownDrainSeconds;

    /** Per-scan byte budget for replaying recorded archive walks; 0 disables. */
    @Value("${analysis.ai-mem.walk-cache-max-bytes:134217728}")
    private long walkCacheMaxBytes;

    /** W2/TODO-167：巡检循环上下文治理（与审计侧 ai.audit.context-ledger-enabled 同口径，默认关闭）。 */
    @Value("${analysis.ai-mem.context-ledger-enabled:false}")
    private boolean contextLedgerEnabled;

    /** W2/TODO-167：巡检上下文窗口预算（token 估算）。 */
    @Value("${analysis.ai-mem.context-window-tokens:131072}")
    private long contextWindowTokens;

    /** 按模型窗口覆盖表（与审计侧 ai.audit.context-window-model-overrides 同格式），未命中回退 context-window-tokens。 */
    @Value("${analysis.ai-mem.context-window-model-overrides:}")
    private String contextWindowModelOverrides;

    /** W2/TODO-167：收束轮答案预留（token）。 */
    @Value("${analysis.ai-mem.context-reserve-tokens:8192}")
    private long contextReserveTokens;

    public int getMaxFiles() {
        return Math.max(1, Math.min(maxFiles, 80));
    }

    public int getMaxFileChars() {
        return Math.max(400, Math.min(maxFileChars, 12000));
    }

    public int getMaxFindings() {
        return Math.max(1, Math.min(maxFindings, 500));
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
        return Math.max(2, Math.min(agentMaxTurns, 64));
    }

    public int getOneShotMaxShards() {
        return Math.max(1, Math.min(oneShotMaxShards, 16));
    }

    /** JSON 数组形态的 CLI 参数（每元素一个参数，占位符逐个替换）；空则回落旧模板 split。 */
    public String getCliArgs() {
        return cliArgs == null ? "" : cliArgs.trim();
    }

    public boolean isAsyncExecutorEnabled() {
        return asyncExecutorEnabled;
    }

    public int getConcurrency() {
        return Math.max(1, Math.min(concurrency, 8));
    }

    public int getQueueCapacity() {
        return Math.max(1, Math.min(queueCapacity, 64));
    }

    public int getRunTimeoutSeconds() {
        return Math.max(5, Math.min(runTimeoutSeconds, 86400));
    }

    public long getMaxTokensPerRun() {
        return maxTokensPerRun <= 0 ? 0 : Math.min(maxTokensPerRun, 100_000_000L);
    }

    public int getResultTtlSeconds() {
        return Math.max(5, Math.min(resultTtlSeconds, 86400));
    }

    public int getMaxCompletedResults() {
        return Math.max(10, Math.min(maxCompletedResults, 1000));
    }

    public int getShutdownDrainSeconds() {
        return Math.max(0, Math.min(shutdownDrainSeconds, 300));
    }

    public long getWalkCacheMaxBytes() {
        return walkCacheMaxBytes <= 0 ? 0 : Math.min(walkCacheMaxBytes, 1_073_741_824L);
    }

    public boolean isContextLedgerEnabled() {
        return contextLedgerEnabled;
    }

    public long getContextWindowTokens() {
        return contextWindowTokens > 0 ? contextWindowTokens : 131072L;
    }

    public String getContextWindowModelOverrides() {
        return contextWindowModelOverrides;
    }

    public long getContextReserveTokens() {
        return contextReserveTokens >= 0 ? contextReserveTokens : 8192L;
    }
}
