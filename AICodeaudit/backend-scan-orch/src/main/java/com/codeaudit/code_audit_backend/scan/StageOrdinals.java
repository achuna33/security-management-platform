package com.codeaudit.code_audit_backend.scan;

import java.util.HashMap;
import java.util.Map;

/**
 * 阶段名 → 单调序号映射（时间线与进度守卫共用）。
 *
 * 序号来源 {@link ScanStage#ordinal()}；历史遗留阶段名（非 ScanStage 成员）
 * 映射到语义等价序号；完全未知的阶段名返回 -1，表示不参与单调判定
 * （信息性行，允许记录，沿用最近序号）。
 */
public final class StageOrdinals {

    private static final Map<String, Integer> LEGACY_STAGES = new HashMap<>();

    static {
        // AuditTaskServiceImpl 历史写入的阶段名（早于 ScanStage 统一）
        LEGACY_STAGES.put("INITIALIZING", ScanStage.PREPARE.ordinal());
        LEGACY_STAGES.put("RETRY_SCHEDULED", ScanStage.PREPARE.ordinal());
    }

    private StageOrdinals() {
    }

    public static int ordinalOf(String stage) {
        if (stage == null || stage.isEmpty()) {
            return -1;
        }
        try {
            return ScanStage.valueOf(stage).ordinal();
        } catch (IllegalArgumentException notScanStage) {
            Integer legacy = LEGACY_STAGES.get(stage);
            return legacy != null ? legacy : -1;
        }
    }

    public static boolean isTerminal(String stage) {
        if (stage == null) {
            return false;
        }
        switch (stage) {
            case "COMPLETED":
            case "FAILED":
            case "TIMEOUT":
            case "CANCELLED":
                return true;
            default:
                return false;
        }
    }
}
