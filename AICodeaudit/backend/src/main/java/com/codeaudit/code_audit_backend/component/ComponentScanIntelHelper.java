package com.codeaudit.code_audit_backend.component;

import com.codeaudit.code_audit_backend.dto.VulnIntelStatusDTO;
import com.codeaudit.code_audit_backend.vulnintel.VulnIntelAdminService;
import lombok.RequiredArgsConstructor;
import lombok.Value;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Component
@RequiredArgsConstructor
public class ComponentScanIntelHelper {

    private final VulnIntelAdminService vulnIntelAdminService;

    public IntelProbe probe() {
        VulnIntelStatusDTO status = vulnIntelAdminService.getStatus();
        Map<String, Object> snapshot = new LinkedHashMap<String, Object>();
        snapshot.put("enabled", status.isEnabled());
        snapshot.put("stale", status.isStale());
        snapshot.put("totalEntries", status.getTotalEntries());
        snapshot.put("staleThresholdDays", status.getStaleThresholdDays());
        snapshot.put("daysSinceLastSuccessSync", status.getDaysSinceLastSuccessSync());
        snapshot.put("lastSuccessSyncAt", status.getLastSuccessSyncAt());
        snapshot.put("entriesByEcosystem", status.getEntriesByEcosystem());
        snapshot.put("lastSyncFailed", status.isLastSyncFailed());

        List<String> warnings = new ArrayList<String>();
        if (!status.isEnabled()) {
            warnings.add("漏洞库功能未启用，组件 CVE 匹配可能不可用");
        } else if (status.getTotalEntries() <= 0) {
            warnings.add("本地漏洞库为空，建议先同步 Maven/npm/PyPI/Packagist/Go/Rust/Ruby/NuGet/Pub/CocoaPods 漏洞库");
        }
        if (status.isStale()) {
            int days = status.getDaysSinceLastSuccessSync() != null ? status.getDaysSinceLastSuccessSync() : -1;
            if (days >= 0) {
                warnings.add("漏洞库已 " + days + " 天未更新（阈值 "
                        + status.getStaleThresholdDays() + " 天），匹配结果可能不完整");
            } else {
                warnings.add("漏洞库从未成功更新，建议先完成同步");
            }
        }
        if (status.isLastSyncFailed()) {
            warnings.add("最近一次漏洞库同步失败，请检查同步任务");
        }
        return new IntelProbe(snapshot, warnings);
    }

    public Map<String, Object> snapshotOnly() {
        return probe().getSnapshot();
    }

    @Value
    public static class IntelProbe {
        Map<String, Object> snapshot;
        List<String> warnings;
    }
}
