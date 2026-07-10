package com.codeaudit.code_audit_backend.vulnintel;

import com.codeaudit.code_audit_backend.dto.VulnIntelStatusDTO;
import com.codeaudit.code_audit_backend.dto.VulnIntelSyncRunDTO;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Service
@RequiredArgsConstructor
public class VulnIntelAdminService {

    private final VulnIntelQueryService queryService;
    private final VulnIntelSyncService syncService;
    private final VulnIntelSyncRunRepository syncRunRepository;
    private final CveMetadataRepository cveMetadataRepository;
    private final VulnIntelSyncProgressHelper progressHelper;

    @Value("${vuln.intel.sync.scheduled-enabled:false}")
    private boolean scheduledSyncEnabled;

    @Value("${vuln.intel.sync.stale-days:7}")
    private int staleThresholdDays;

    public VulnIntelStatusDTO getStatus() {
        VulnIntelStatusDTO dto = new VulnIntelStatusDTO();
        dto.setEnabled(queryService.isEnabled());
        dto.setSyncing(syncService.isSyncing());
        dto.setTotalEntries(queryService.totalEntries());
        dto.setCveMetadataCount(cveMetadataRepository.count());

        Map<String, Long> byEco = new LinkedHashMap<String, Long>();
        Map<String, LocalDateTime> lastSuccess = new LinkedHashMap<String, LocalDateTime>();
        for (String eco : syncService.configuredEcosystems()) {
            byEco.put(eco, queryService.countByEcosystem(eco));
            lastSuccess.put(eco, resolveLastSuccessForEcosystem(eco));
        }
        dto.setEntriesByEcosystem(byEco);
        dto.setLastSuccessSync(lastSuccess);

        List<String> configured = syncService.configuredEcosystems();
        syncRunRepository.findFirstByStatusOrderByStartedAtDesc("running").ifPresent(run -> {
            VulnIntelSyncRunDTO active = toDto(run, configured);
            dto.setActiveRun(active);
            dto.setProgressPercent(active.getProgressPercent());
        });
        syncRunRepository.findAll().stream()
                .sorted((a, b) -> b.getStartedAt().compareTo(a.getStartedAt()))
                .findFirst()
                .ifPresent(run -> dto.setLastRun(toDto(run, configured)));

        applyFreshness(dto);
        return dto;
    }

    private void applyFreshness(VulnIntelStatusDTO dto) {
        dto.setScheduledSyncEnabled(scheduledSyncEnabled);
        dto.setStaleThresholdDays(staleThresholdDays);

        LocalDateTime lastSuccess = resolveGlobalLastSuccess(dto.getLastSuccessSync());
        dto.setLastSuccessSyncAt(lastSuccess);

        Integer daysSince = null;
        if (lastSuccess != null) {
            daysSince = (int) ChronoUnit.DAYS.between(lastSuccess.toLocalDate(), LocalDateTime.now().toLocalDate());
        }
        dto.setDaysSinceLastSuccessSync(daysSince);
        dto.setStale(lastSuccess == null || (daysSince != null && daysSince >= staleThresholdDays));

        VulnIntelSyncRunDTO lastRun = dto.getLastRun();
        boolean lastFailed = lastRun != null && "failed".equalsIgnoreCase(lastRun.getStatus());
        dto.setLastSyncFailed(lastFailed);
    }

    private LocalDateTime resolveGlobalLastSuccess(Map<String, LocalDateTime> perEcosystem) {
        LocalDateTime latest = null;
        if (perEcosystem != null) {
            for (LocalDateTime finished : perEcosystem.values()) {
                if (finished != null && (latest == null || finished.isAfter(latest))) {
                    latest = finished;
                }
            }
        }
        if (latest != null) {
            return latest;
        }
        return findLatestSuccessFinish(syncRunRepository.findAll());
    }

    public VulnIntelSyncRunDTO getLatestRun(String ecosystem) {
        List<String> configured = syncService.configuredEcosystems();
        if (ecosystem == null || ecosystem.trim().isEmpty()) {
            return syncRunRepository.findAll().stream()
                    .sorted((a, b) -> b.getStartedAt().compareTo(a.getStartedAt()))
                    .findFirst()
                    .map(run -> toDto(run, configured))
                    .orElse(null);
        }
        return syncRunRepository.findTop5ByEcosystemOrderByStartedAtDesc(ecosystem.trim()).stream()
                .findFirst()
                .map(run -> toDto(run, configured))
                .orElse(null);
    }

    public Map<String, Object> listSyncHistory(int page, int size) {
        int safePage = Math.max(page, 0);
        int safeSize = Math.min(Math.max(size, 1), 100);
        List<String> configured = syncService.configuredEcosystems();
        PageRequest pageable = PageRequest.of(safePage, safeSize, Sort.by(Sort.Direction.DESC, "startedAt"));
        Page<VulnIntelSyncRun> result = syncRunRepository.findAllByOrderByStartedAtDesc(pageable);
        List<VulnIntelSyncRunDTO> content = new ArrayList<VulnIntelSyncRunDTO>();
        for (VulnIntelSyncRun run : result.getContent()) {
            content.add(toDto(run, configured));
        }
        Map<String, Object> response = new HashMap<String, Object>();
        response.put("content", content);
        response.put("totalElements", result.getTotalElements());
        response.put("totalPages", result.getTotalPages());
        response.put("currentPage", result.getNumber());
        response.put("size", result.getSize());
        return response;
    }

    private VulnIntelSyncRunDTO toDto(VulnIntelSyncRun run, List<String> configuredEcosystems) {
        VulnIntelSyncRunDTO dto = new VulnIntelSyncRunDTO();
        dto.setId(run.getId());
        dto.setOperation(run.getOperation() != null ? run.getOperation() : "sync");
        dto.setEcosystem(run.getEcosystem());
        dto.setStatus(run.getStatus());
        dto.setStartedAt(run.getStartedAt());
        dto.setFinishedAt(run.getFinishedAt());
        dto.setFilesProcessed(run.getFilesProcessed());
        dto.setEntriesUpserted(run.getEntriesUpserted());
        dto.setErrorMessage(run.getErrorMessage());
        dto.setCurrentEcosystem(run.getCurrentEcosystem());
        dto.setSyncStage(run.getSyncStage());
        dto.setCurrentEcosystemFilesProcessed(run.getCurrentEcosystemFilesProcessed());
        dto.setTriggerSource(run.getTriggerSource());
        dto.setForceFullDownload(run.getForceFullDownload());
        dto.setWorkerPid(run.getWorkerPid());
        if (run.getStartedAt() != null && run.getFinishedAt() != null) {
            dto.setDurationSeconds(ChronoUnit.SECONDS.between(run.getStartedAt(), run.getFinishedAt()));
        }

        int expected;
        int filesForPercent;
        if ("running".equals(run.getStatus()) && org.springframework.util.StringUtils.hasText(run.getCurrentEcosystem())) {
            expected = progressHelper.expectedFilesForEcosystem(run.getCurrentEcosystem());
            filesForPercent = run.getCurrentEcosystemFilesProcessed() != null
                    ? run.getCurrentEcosystemFilesProcessed() : 0;
        } else {
            expected = progressHelper.expectedFilesForRun(run, configuredEcosystems);
            filesForPercent = run.getFilesProcessed() != null ? run.getFilesProcessed() : 0;
        }
        dto.setExpectedFiles(expected);
        if ("success".equals(run.getStatus())) {
            dto.setProgressPercent(100);
        } else if ("running".equals(run.getStatus())) {
            dto.setProgressPercent(progressHelper.computePercent(filesForPercent, expected));
        }
        return dto;
    }

    private LocalDateTime resolveLastSuccessForEcosystem(String eco) {
        LocalDateTime direct = findLatestSuccessFinish(
                syncRunRepository.findTop5ByEcosystemOrderByStartedAtDesc(eco));
        if (direct != null) {
            return direct;
        }
        return findLatestSuccessFinish(
                syncRunRepository.findTop5ByEcosystemOrderByStartedAtDesc("all"));
    }

    private LocalDateTime findLatestSuccessFinish(List<VulnIntelSyncRun> runs) {
        if (runs == null) {
            return null;
        }
        for (VulnIntelSyncRun run : runs) {
            if (!"success".equals(run.getStatus()) || run.getFinishedAt() == null) {
                continue;
            }
            String op = run.getOperation();
            if (op == null || "sync".equals(op) || "import".equals(op) || "import_batch".equals(op)) {
                return run.getFinishedAt();
            }
        }
        return null;
    }
}
