package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.model.AlertRecord;
import com.codeaudit.code_audit_backend.repository.AlertRecordRepository;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.http.ResponseEntity;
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
import java.util.List;
import java.util.Map;

/**
 * 运维告警查询（P2 告警接线）：OpsMonitor 告警横幅与面板数据源。
 * 鉴权与 SystemMonitorController 现状对齐（JWT；菜单键约束当前为前端侧）。
 */
@RestController
@RequestMapping("/api/system-monitor/alerts")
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
        List<AlertRecord> firing = recordRepository.findByStatusOrderByFirstTriggeredAtDesc(AlertRecord.STATUS_FIRING);
        List<AlertRecord> records;
        if ("all".equalsIgnoreCase(status)) {
            records = recordRepository.findTop200ByOrderByFirstTriggeredAtDesc();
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
