package com.codeaudit.code_audit_backend.alert;

import com.codeaudit.code_audit_backend.model.AlertRecord;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

/**
 * 运维告警阈值与行为配置（P2 告警接线，方案见 AICodeaudit/P2告警接线落地方案.md §5）。
 * 总开关与三个子规则开关须在 contracts/feature-flags.md 登记（FeatureFlagsRegistryTest 校验顶层布尔）。
 */
@Component
@ConfigurationProperties(prefix = "ops.alert")
public class AlertProperties {

    private boolean enabled = true;
    /** 同一告警触发后的静默期：期内不重复外发，到期仍超标则重发。 */
    private int cooldownMinutes = 30;
    private int retentionDays = 90;
    /** 过期告警记录清理 cron（默认每日 03:40，错开既有 03:30 清理任务）。 */
    private String cleanupCron = "0 40 3 * * *";
    /**
     * 持续触发时的重复通知退避上限（倍数）：第 n 次重发的间隔 = cooldown × 2^(n-1)，封顶本倍数；
     * 1 = 不退避（恒按 cooldown 重发）。TODO-241（OPS-06）：长期不恢复的告警不再每 30 分钟刷一次。
     */
    private int repeatBackoffMaxMultiplier = 16;
    /**
     * 一次性信号（如补码对账缺口 supply_gap_file_present，直接写成触发中、没有规则负责恢复）
     * 超过该时长自动转为已恢复，避免「触发中」数量只增不减。TODO-241（OPS-03）；0 = 不自动恢复。
     */
    private int oneShotTtlMinutes = 120;

    private final FallbackRate fallbackRate = new FallbackRate();
    private final EngineLoad engineLoad = new EngineLoad();
    private final EngineOffline engineOffline = new EngineOffline();
    /** TODO-128 L1：内容库导入失败告警（FAILED 即触发，回灌 READY 即恢复）。 */
    private final CodeStoreImport codestoreImport = new CodeStoreImport();

    public static class FallbackRate {
        private boolean enabled = true;
        private long evaluateIntervalMs = 60000L;
        /** 统计窗口长度。 */
        private int windowMinutes = 60;
        /** 窗口内降级 run 占比超过该百分比即告警（引擎分离方案 §6.4：1h 窗口 >5%）。 */
        private double thresholdPercent = 5.0;
        /** 窗口内 run 总数下限，小样本不判定，避免低流量误报。 */
        private int minRuns = 10;
        /** 连续 N 轮超标才触发（去抖）。 */
        private int debounceRounds = 2;

        public boolean isEnabled() {
            return enabled;
        }

        public void setEnabled(boolean enabled) {
            this.enabled = enabled;
        }

        public long getEvaluateIntervalMs() {
            return evaluateIntervalMs;
        }

        public void setEvaluateIntervalMs(long evaluateIntervalMs) {
            this.evaluateIntervalMs = evaluateIntervalMs;
        }

        public int getWindowMinutes() {
            return windowMinutes;
        }

        public void setWindowMinutes(int windowMinutes) {
            this.windowMinutes = windowMinutes;
        }

        public double getThresholdPercent() {
            return thresholdPercent;
        }

        public void setThresholdPercent(double thresholdPercent) {
            this.thresholdPercent = thresholdPercent;
        }

        public int getMinRuns() {
            return minRuns;
        }

        public void setMinRuns(int minRuns) {
            this.minRuns = minRuns;
        }

        public int getDebounceRounds() {
            return debounceRounds;
        }

        public void setDebounceRounds(int debounceRounds) {
            this.debounceRounds = debounceRounds;
        }
    }

    public static class EngineLoad {
        private boolean enabled = true;
        private long evaluateIntervalMs = 15000L;
        /** 队列深度告警阈值 = max(ceil(maxConcurrency × 该百分比), 1)；容量未知按 64 计。 */
        private int capacityPercent = 75;
        /** 持续超过阈值满该分钟数才告警（引擎分离方案 §6.4：持续 10min）。 */
        private int sustainMinutes = 10;
        /** 单实例内存窗口最多保留样本数（15s 心跳粒度 × 11min ≈ 45，留余量）。 */
        private int maxSamplesPerInstance = 120;
        /** 持续性判定本身即去抖，触发轮数固定 1（该字段保留以便调参）。 */
        private int debounceRounds = 1;

        public boolean isEnabled() {
            return enabled;
        }

        public void setEnabled(boolean enabled) {
            this.enabled = enabled;
        }

        public long getEvaluateIntervalMs() {
            return evaluateIntervalMs;
        }

        public void setEvaluateIntervalMs(long evaluateIntervalMs) {
            this.evaluateIntervalMs = evaluateIntervalMs;
        }

        public int getCapacityPercent() {
            return capacityPercent;
        }

        public void setCapacityPercent(int capacityPercent) {
            this.capacityPercent = capacityPercent;
        }

        public int getSustainMinutes() {
            return sustainMinutes;
        }

        public void setSustainMinutes(int sustainMinutes) {
            this.sustainMinutes = sustainMinutes;
        }

        public int getMaxSamplesPerInstance() {
            return maxSamplesPerInstance;
        }

        public void setMaxSamplesPerInstance(int maxSamplesPerInstance) {
            this.maxSamplesPerInstance = maxSamplesPerInstance;
        }

        public int getDebounceRounds() {
            return debounceRounds;
        }

        public void setDebounceRounds(int debounceRounds) {
            this.debounceRounds = debounceRounds;
        }
    }

    public static class EngineOffline {
        private boolean enabled = true;
        private long evaluateIntervalMs = 15000L;
        /** 心跳超时离线为 critical；GRACEFUL_SHUTDOWN 只记表不外发。 */
        private int debounceRounds = 2;
        /** 心跳超时离线需持续超过该时长才告警（抖动抑制，TODO-241 / OPS-04）；0 = 不抑制。 */
        private int minOfflineSeconds = 180;
        /** 优雅下线后超过该时长仍未恢复，按离线告警（TODO-241 / OPS-07：停了忘记拉起）；0 = 不告警。 */
        private int shutdownGraceMinutes = 10;

        public boolean isEnabled() {
            return enabled;
        }

        public void setEnabled(boolean enabled) {
            this.enabled = enabled;
        }

        public long getEvaluateIntervalMs() {
            return evaluateIntervalMs;
        }

        public void setEvaluateIntervalMs(long evaluateIntervalMs) {
            this.evaluateIntervalMs = evaluateIntervalMs;
        }

        public int getDebounceRounds() {
            return debounceRounds;
        }

        public void setDebounceRounds(int debounceRounds) {
            this.debounceRounds = debounceRounds;
        }

        public int getMinOfflineSeconds() {
            return minOfflineSeconds;
        }

        public void setMinOfflineSeconds(int minOfflineSeconds) {
            this.minOfflineSeconds = Math.max(0, minOfflineSeconds);
        }

        public int getShutdownGraceMinutes() {
            return shutdownGraceMinutes;
        }

        public void setShutdownGraceMinutes(int shutdownGraceMinutes) {
            this.shutdownGraceMinutes = Math.max(0, shutdownGraceMinutes);
        }
    }

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public int getCooldownMinutes() {
        return cooldownMinutes;
    }

    public void setCooldownMinutes(int cooldownMinutes) {
        this.cooldownMinutes = cooldownMinutes;
    }

    public int getRetentionDays() {
        return retentionDays;
    }

    public void setRetentionDays(int retentionDays) {
        this.retentionDays = retentionDays;
    }

    public int getRepeatBackoffMaxMultiplier() {
        return repeatBackoffMaxMultiplier;
    }

    public void setRepeatBackoffMaxMultiplier(int repeatBackoffMaxMultiplier) {
        this.repeatBackoffMaxMultiplier = Math.max(1, repeatBackoffMaxMultiplier);
    }

    public int getOneShotTtlMinutes() {
        return oneShotTtlMinutes;
    }

    public void setOneShotTtlMinutes(int oneShotTtlMinutes) {
        this.oneShotTtlMinutes = Math.max(0, oneShotTtlMinutes);
    }

    public String getCleanupCron() {
        return cleanupCron;
    }

    public void setCleanupCron(String cleanupCron) {
        this.cleanupCron = cleanupCron;
    }

    public FallbackRate getFallbackRate() {
        return fallbackRate;
    }

    public EngineLoad getEngineLoad() {
        return engineLoad;
    }

    public EngineOffline getEngineOffline() {
        return engineOffline;
    }

    public CodeStoreImport getCodestoreImport() {
        return codestoreImport;
    }

    /** TODO-128 L1：内容库导入失败告警参数（FAILED 状态即事实，无需去抖）。 */
    public static class CodeStoreImport {
        private boolean enabled = true;
        private long evaluateIntervalMs = 60000L;

        public boolean isEnabled() {
            return enabled;
        }

        public void setEnabled(boolean enabled) {
            this.enabled = enabled;
        }

        public long getEvaluateIntervalMs() {
            return evaluateIntervalMs;
        }

        public void setEvaluateIntervalMs(long evaluateIntervalMs) {
            this.evaluateIntervalMs = evaluateIntervalMs;
        }
    }

    public int debounceRoundsFor(String ruleKey) {
        if (AlertRecord.RULE_FALLBACK_RATE.equals(ruleKey)) {
            return Math.max(1, fallbackRate.getDebounceRounds());
        }
        if (AlertRecord.RULE_ENGINE_QUEUE_DEPTH.equals(ruleKey)) {
            return Math.max(1, engineLoad.getDebounceRounds());
        }
        if (AlertRecord.RULE_ENGINE_OFFLINE.equals(ruleKey)) {
            return Math.max(1, engineOffline.getDebounceRounds());
        }
        if (AlertRecord.RULE_CODESTORE_IMPORT_FAILED.equals(ruleKey)) {
            // TODO-128：FAILED 是落库事实而非采样抖动，1 轮即触发
            return 1;
        }
        return 2;
    }
}
