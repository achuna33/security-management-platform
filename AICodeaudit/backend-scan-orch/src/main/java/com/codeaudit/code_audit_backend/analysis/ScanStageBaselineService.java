package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.model.AuditTaskStageEvent;
import com.codeaudit.code_audit_backend.repository.AuditTaskStageEventRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * T3/TODO-148：扫描阶段耗时基线——聚合 audit_task_stage_events 的窗口数据
 * （count / avg / p95 / max per stage + 任务数），用于版本间对拍与性能回退可见。
 * 今天这种「17 分钟藏在 72% 里」的情况在基线报表里直接现形。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class ScanStageBaselineService {

    private static final int MAX_DAYS = 90;
    private static final int MIN_DAYS = 1;

    private final AuditTaskStageEventRepository stageEventRepository;

    public Map<String, Object> baseline(int days) {
        int window = Math.max(MIN_DAYS, Math.min(MAX_DAYS, days));
        LocalDateTime since = LocalDateTime.now().minusDays(window);
        List<AuditTaskStageEvent> events;
        try {
            events = stageEventRepository.findByStartedAtAfterOrderByIdAsc(since);
        } catch (Exception e) {
            log.warn("阶段基线查询失败: {}", e.getMessage());
            events = Collections.emptyList();
        }

        Map<String, List<Long>> durationsByStage = new TreeMap<String, List<Long>>();
        java.util.Set<Long> tasks = new java.util.HashSet<Long>();
        for (AuditTaskStageEvent event : events) {
            if (event == null || !StringUtils.hasText(event.getStage())
                    || event.getStartedAt() == null || event.getEndedAt() == null) {
                continue;
            }
            long durationMs = java.time.Duration.between(event.getStartedAt(), event.getEndedAt()).toMillis();
            if (durationMs < 0) {
                continue;
            }
            tasks.add(event.getAuditTaskId());
            List<Long> bucket = durationsByStage.get(event.getStage());
            if (bucket == null) {
                bucket = new ArrayList<Long>();
                durationsByStage.put(event.getStage(), bucket);
            }
            bucket.add(durationMs);
        }

        List<Map<String, Object>> stages = new ArrayList<Map<String, Object>>();
        for (Map.Entry<String, List<Long>> entry : durationsByStage.entrySet()) {
            List<Long> durations = entry.getValue();
            Collections.sort(durations);
            Map<String, Object> row = new LinkedHashMap<String, Object>();
            row.put("stage", entry.getKey());
            row.put("count", durations.size());
            row.put("avgMs", durations.stream().mapToLong(Long::longValue).average().orElse(0.0));
            row.put("p50Ms", percentile(durations, 0.50));
            row.put("p95Ms", percentile(durations, 0.95));
            row.put("maxMs", durations.get(durations.size() - 1));
            stages.add(row);
        }

        Map<String, Object> out = new LinkedHashMap<String, Object>();
        out.put("days", window);
        out.put("tasks", tasks.size());
        out.put("stageEvents", events.size());
        out.put("stages", stages);
        return out;
    }

    /** 最近邻秩法（nearest-rank）：p50 三样本取中位、p95 小样本取最大，监控口径直观。 */
    private static long percentile(List<Long> sorted, double quantile) {
        if (sorted.isEmpty()) {
            return 0L;
        }
        int index = (int) Math.ceil(quantile * sorted.size()) - 1;
        if (index < 0) {
            index = 0;
        }
        if (index >= sorted.size()) {
            index = sorted.size() - 1;
        }
        return sorted.get(index);
    }
}
