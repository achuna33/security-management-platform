package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.analysis.ScanStageBaselineService;
import com.codeaudit.code_audit_backend.engine.EngineRegistryService;
import com.codeaudit.code_audit_backend.service.ConnectionStatusService;
import com.sun.management.OperatingSystemMXBean;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.lang.management.ManagementFactory;
import java.lang.management.MemoryMXBean;
import java.lang.management.MemoryUsage;
import java.lang.management.ThreadMXBean;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/system-monitor")
// TODO-241（运维验收 OPS-30）：运维监控读接口含主机 / 连接 / 引擎 / 告警 / Token 用量等内部信息，
// 此前无授权声明、落到「登录即可」，普通用户可越过菜单直接读取。与「运维监控」菜单的可见角色对齐。
@PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
public class SystemMonitorController {

    private final ConnectionStatusService connectionStatusService;
    private final EngineRegistryService engineRegistryService;
    private final ScanStageBaselineService scanStageBaselineService;

    public SystemMonitorController(ConnectionStatusService connectionStatusService,
                                   EngineRegistryService engineRegistryService,
                                   ScanStageBaselineService scanStageBaselineService) {
        this.connectionStatusService = connectionStatusService;
        this.engineRegistryService = engineRegistryService;
        this.scanStageBaselineService = scanStageBaselineService;
    }

    /** T3/TODO-148：扫描阶段耗时基线（count/avg/p50/p95/max per stage）——版本间对拍防性能回退。 */
    @GetMapping("/scan-stage-baseline")
    public ResponseEntity<Map<String, Object>> getScanStageBaseline(
            @RequestParam(name = "days", defaultValue = "7") int days) {
        return ResponseEntity.ok(scanStageBaselineService.baseline(days));
    }

    @GetMapping("/engines")
    public ResponseEntity<Map<String, Object>> getEngines() {
        return ResponseEntity.ok(engineRegistryService.queryEngines());
    }

    @GetMapping("/engines/events")
    public ResponseEntity<List<Map<String, Object>>> getEngineEvents(
            @RequestParam(value = "engineCode", required = false) String engineCode,
            @RequestParam(value = "limit", required = false, defaultValue = "50") int limit) {
        return ResponseEntity.ok(engineRegistryService.queryEvents(engineCode, limit));
    }

    /** 离线实例记录清理预览（dry-run 计数；只删 OFFLINE，ONLINE 永不删）。 */
    @GetMapping("/engines/instances/cleanup/preview")
    public ResponseEntity<Map<String, Object>> previewEngineInstanceCleanup(
            @RequestParam(value = "engineCode", required = false) String engineCode,
            @RequestParam(value = "offlineBeforeDays", required = false, defaultValue = "7") Integer offlineBeforeDays,
            @RequestParam(value = "keepGraceful", required = false, defaultValue = "true") Boolean keepGraceful) {
        return ResponseEntity.ok(engineRegistryService.cleanupOfflineInstances(
                engineCode, offlineBeforeDays, keepGraceful, true));
    }

    /** 离线实例记录清理执行（ADMIN+，见 SecurityConfig；连同事件一并删除）。 */
    @PostMapping("/engines/instances/cleanup")
    public ResponseEntity<Map<String, Object>> cleanupEngineInstances(
            @RequestBody CleanupRequest body) {
        return ResponseEntity.ok(engineRegistryService.cleanupOfflineInstances(
                body.getEngineCode(), body.getOfflineBeforeDays(), body.getKeepGraceful(), false));
    }

    public static class CleanupRequest {
        private String engineCode;
        private Integer offlineBeforeDays;
        private Boolean keepGraceful;

        public String getEngineCode() {
            return engineCode;
        }

        public void setEngineCode(String engineCode) {
            this.engineCode = engineCode;
        }

        public Integer getOfflineBeforeDays() {
            return offlineBeforeDays;
        }

        public void setOfflineBeforeDays(Integer offlineBeforeDays) {
            this.offlineBeforeDays = offlineBeforeDays;
        }

        public Boolean getKeepGraceful() {
            return keepGraceful;
        }

        public void setKeepGraceful(Boolean keepGraceful) {
            this.keepGraceful = keepGraceful;
        }
    }

    @GetMapping("/connection-status")
    public ResponseEntity<Map<String, Object>> getConnectionStatus() {
        return ResponseEntity.ok(connectionStatusService.checkAll());
    }

    @GetMapping("/host-resources")
    public ResponseEntity<Map<String, Object>> getHostResources() {
        Map<String, Object> result = new HashMap<>();

        OperatingSystemMXBean osBean = (OperatingSystemMXBean) ManagementFactory.getOperatingSystemMXBean();
        MemoryMXBean memoryMXBean = ManagementFactory.getMemoryMXBean();
        ThreadMXBean threadMXBean = ManagementFactory.getThreadMXBean();

        long totalPhysicalMemory = osBean.getTotalPhysicalMemorySize();
        long freePhysicalMemory = osBean.getFreePhysicalMemorySize();
        long usedPhysicalMemory = Math.max(0, totalPhysicalMemory - freePhysicalMemory);

        MemoryUsage heapUsage = memoryMXBean.getHeapMemoryUsage();
        MemoryUsage nonHeapUsage = memoryMXBean.getNonHeapMemoryUsage();

        result.put("systemCpuLoad", roundPercent(osBean.getSystemCpuLoad()));
        result.put("processCpuLoad", roundPercent(osBean.getProcessCpuLoad()));
        result.put("cpuCores", osBean.getAvailableProcessors());
        result.put("systemLoadAverage", osBean.getSystemLoadAverage());

        result.put("totalPhysicalMemory", totalPhysicalMemory);
        result.put("usedPhysicalMemory", usedPhysicalMemory);
        result.put("freePhysicalMemory", freePhysicalMemory);

        result.put("heapUsed", heapUsage.getUsed());
        result.put("heapCommitted", heapUsage.getCommitted());
        result.put("heapMax", heapUsage.getMax());
        result.put("nonHeapUsed", nonHeapUsage.getUsed());
        result.put("nonHeapCommitted", nonHeapUsage.getCommitted());

        result.put("threadCount", threadMXBean.getThreadCount());
        result.put("daemonThreadCount", threadMXBean.getDaemonThreadCount());

        return ResponseEntity.ok(result);
    }

    private double roundPercent(double cpuLoad) {
        if (cpuLoad < 0) {
            return 0.0D;
        }
        return Math.round(cpuLoad * 10000.0D) / 100.0D;
    }
}
