package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.model.AlertRecord;
import com.codeaudit.code_audit_backend.repository.AlertRecordRepository;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.Comparator;
import java.util.List;
import java.util.Map;

/**
 * 运维告警查询（P2 告警接线）：OpsMonitor 告警横幅与面板数据源。
 * 鉴权与 SystemMonitorController 现状对齐（JWT；菜单键约束当前为前端侧）。
 */
@RestController
@RequestMapping("/api/system-monitor/alerts")
// TODO-241（运维验收 OPS-30）：运维监控读接口含主机 / 连接 / 引擎 / 告警 / Token 用量等内部信息，
// 此前无授权声明、落到「登录即可」，普通用户可越过菜单直接读取。与「运维监控」菜单的可见角色对齐。
@PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
public class AlertController {

    private static final DateTimeFormatter ISO = DateTimeFormatter.ISO_OFFSET_DATE_TIME;

    private final AlertRecordRepository recordRepository;
    private final ObjectMapper objectMapper;

    public AlertController(AlertRecordRepository recordRepository, ObjectMapper objectMapper) {
        this.recordRepository = recordRepository;
        this.objectMapper = objectMapper;
    }

    @GetMapping
    public ResponseEntity<Map<String, Object>> getAlerts(
            @RequestParam(value = "status", required = false, defaultValue = "firing") String status,
            @RequestParam(value = "limit", required = false, defaultValue = "50") int limit) {
        int capped = Math.max(1, Math.min(limit, 200));
        // TODO-241（运维验收 OPS-03）：触发中的告警按「严重 → 警告 → 提示」置顶；status=all 时先给全部触发中，
        // 再用最近的已恢复记录补足——此前 all 取「最近首次触发」前 200 条，触发中的会被大量抖动后
        // 自动恢复的记录挤出列表，出现「横幅 7 条严重触发中、列表全是已恢复」。
        List<AlertRecord> firing = new ArrayList<AlertRecord>(
                recordRepository.findByStatusOrderByFirstTriggeredAtDesc(AlertRecord.STATUS_FIRING));
        firing.sort(SEVERITY_FIRST);
        List<AlertRecord> records;
        if ("all".equalsIgnoreCase(status)) {
            records = new ArrayList<AlertRecord>(firing);
            if (records.size() < capped) {
                List<AlertRecord> recentResolved =
                        recordRepository.findByStatusOrderByFirstTriggeredAtDesc(AlertRecord.STATUS_RESOLVED);
                records.addAll(recentResolved.subList(0, Math.min(recentResolved.size(), capped - records.size())));
            }
        } else if ("resolved".equalsIgnoreCase(status)) {
            records = recordRepository.findByStatusOrderByFirstTriggeredAtDesc(AlertRecord.STATUS_RESOLVED);
        } else {
            records = firing;
        }
        if (records.size() > capped) {
            records = records.subList(0, capped);
        }

        Map<String, Object> summary = new LinkedHashMap<String, Object>();
        summary.put("firingCount", Integer.valueOf(firing.size()));
        int critical = 0;
        for (AlertRecord record : firing) {
            if (AlertRecord.SEVERITY_CRITICAL.equals(record.getSeverity())) {
                critical++;
            }
        }
        summary.put("criticalFiringCount", Integer.valueOf(critical));
        // 面板据此提示「还有更早的告警未显示」，并标注数据更新时间
        summary.put("resolvedCount", Long.valueOf(recordRepository.countByStatus(AlertRecord.STATUS_RESOLVED)));
        summary.put("returnedCount", Integer.valueOf(records.size()));
        summary.put("serverTime", ISO.format(Instant.now().atOffset(ZoneOffset.UTC)));

        List<Map<String, Object>> alerts = new ArrayList<Map<String, Object>>();
        for (AlertRecord record : records) {
            alerts.add(toView(record));
        }
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        body.put("summary", summary);
        body.put("alerts", alerts);
        return ResponseEntity.ok(body);
    }

    @GetMapping("/summary")
    public ResponseEntity<Map<String, Object>> getSummary() {
        List<AlertRecord> firing = recordRepository.findByStatusOrderByFirstTriggeredAtDesc(AlertRecord.STATUS_FIRING);
        int critical = 0;
        for (AlertRecord record : firing) {
            if (AlertRecord.SEVERITY_CRITICAL.equals(record.getSeverity())) {
                critical++;
            }
        }
        Map<String, Object> summary = new LinkedHashMap<String, Object>();
        summary.put("firingCount", Integer.valueOf(firing.size()));
        summary.put("criticalFiringCount", Integer.valueOf(critical));
        return ResponseEntity.ok(summary);
    }

    private static final Comparator<AlertRecord> SEVERITY_FIRST = new Comparator<AlertRecord>() {
        private int rank(String severity) {
            if (AlertRecord.SEVERITY_CRITICAL.equals(severity)) {
                return 0;
            }
            return AlertRecord.SEVERITY_WARNING.equals(severity) ? 1 : 2;
        }

        @Override
        public int compare(AlertRecord left, AlertRecord right) {
            int bySeverity = rank(left.getSeverity()) - rank(right.getSeverity());
            if (bySeverity != 0) {
                return bySeverity;
            }
            // 更早触发的排前面（持续最久的最需要先处理）
            if (left.getFirstTriggeredAt() == null || right.getFirstTriggeredAt() == null) {
                return left.getFirstTriggeredAt() == null ? 1 : -1;
            }
            return left.getFirstTriggeredAt().compareTo(right.getFirstTriggeredAt());
        }
    };

    private Map<String, Object> toView(AlertRecord record) {
        Map<String, Object> view = new LinkedHashMap<String, Object>();
        view.put("id", record.getId());
        view.put("ruleKey", record.getRuleKey());
        view.put("severity", record.getSeverity());
        view.put("status", record.getStatus());
        view.put("dimension", fromJson(record.getDimensionJson()));
        view.put("metricName", record.getMetricName());
        view.put("metricValue", record.getMetricValue());
        view.put("thresholdValue", record.getThresholdValue());
        view.put("windowSummary", fromJson(record.getWindowSummaryJson()));
        view.put("firstTriggeredAt", formatTime(record.getFirstTriggeredAt()));
        view.put("lastNotifiedAt", formatTime(record.getLastNotifiedAt()));
        view.put("resolvedAt", formatTime(record.getResolvedAt()));
        if (record.getFirstTriggeredAt() != null) {
            Instant end = record.getResolvedAt() != null ? record.getResolvedAt() : Instant.now();
            long minutes = Math.max(0, Duration.between(record.getFirstTriggeredAt(), end).toMinutes());
            view.put("lastedMinutes", Long.valueOf(minutes));
        }
        view.put("createdAt", formatTime(record.getCreatedAt()));
        return view;
    }

    private Map<String, Object> fromJson(String json) {
        if (json == null || json.isEmpty()) {
            return null;
        }
        try {
            return objectMapper.readValue(json, new TypeReference<Map<String, Object>>() {
            });
        } catch (Exception e) {
            return null;
        }
    }

    private String formatTime(Instant instant) {
        if (instant == null) {
            return null;
        }
        return ISO.format(instant.atOffset(ZoneOffset.UTC));
    }
}
