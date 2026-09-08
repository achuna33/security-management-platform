package com.codeaudit.code_audit_backend.audit;

import org.springframework.stereotype.Component;

import com.codeaudit.code_audit_backend.eventbus.EventBusProperties;

/**
 * 扫描事件按项目灰度路由（微服务改造 M1"5% → 100% 灰度"的路由判定器）。
 *
 * <p>确定性哈希路由：同一 projectId 恒定落在同一侧，保证灰度切换期间
 * 单一项目的事件流不出现"半灰"状态。百分比配置
 * {@code audit.eventbus.scan-routing-percent}（0~100，默认 100=全量发布）；
 * 双写总开关仍由 scan-*-dual-publish 控制，本策略只在其开启后收窄范围。
 *
 * <p>M1 灰度期：生产侧按百分比放量（对账用）；消费侧切换（scan-orchestrator
 * 独立进程按同策略领任务）上线后沿用同一哈希函数，两侧判定一致。
 */
@Component
public class ScanEventRoutingPolicy {

    private final EventBusProperties properties;

    public ScanEventRoutingPolicy(EventBusProperties properties) {
        this.properties = properties;
    }

    /** 该项目的事件是否应发布（publish 侧）或消费（consume 侧）。 */
    public boolean shouldPublish(Long projectId) {
        int percent = clampPercent(properties.getScanRoutingPercent());
        if (percent >= 100) {
            return true;
        }
        if (percent <= 0) {
            return false;
        }
        long bucket = positiveHash(projectId) % 100;
        return bucket < percent;
    }

    private static int clampPercent(int percent) {
        return Math.max(0, Math.min(100, percent));
    }

    /** 正向稳定哈希（同输入恒定同输出；与 Long.hashCode 的负值域解耦）。 */
    static long positiveHash(Long projectId) {
        if (projectId == null) {
            return 0;
        }
        long h = projectId.hashCode() & 0xffffffffL;
        // 雪花打散一次，避免连续 id 全部落同一侧
        h ^= (h >>> 16);
        h *= 0x45d9f3bL;
        h ^= (h >>> 16);
        return h & 0xffffffffL;
    }
}
