package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.Map;

@Data
public class VulnIntelStatusDTO {
    private boolean enabled;
    private boolean syncing;
    private long totalEntries;
    private Map<String, Long> entriesByEcosystem = new LinkedHashMap<String, Long>();
    private Map<String, LocalDateTime> lastSuccessSync = new LinkedHashMap<String, LocalDateTime>();
    private VulnIntelSyncRunDTO activeRun;
    private VulnIntelSyncRunDTO lastRun;
    private long cveMetadataCount;
    /** 与 activeRun 同步，便于前端直接读取 */
    private Integer progressPercent;
    /** 是否开启定时（每周）同步 */
    private boolean scheduledSyncEnabled;
    /** 全局最近一次成功同步（OSV 导入/在线同步）完成时间 */
    private LocalDateTime lastSuccessSyncAt;
    /** 距上次成功同步的天数；从未成功时为 null */
    private Integer daysSinceLastSuccessSync;
    /** 超过 staleThresholdDays 未成功同步，或从未同步 */
    private boolean stale;
    /** 判定过期的天数阈值（默认 7） */
    private int staleThresholdDays;
    /** 最近一次同步任务是否失败 */
    private boolean lastSyncFailed;
}
