package com.codeaudit.code_audit_backend.alert;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 单个规则维度一轮评估的快照：breach 与否 + 触发时的上下文（载荷/面板展示用）。
 * 字段保持可空宽松——normal 信号只填定位字段。
 */
public class AlertSignal {

    private final String ruleKey;
    private final String dedupKey;
    private final boolean breach;
    private final String severity;
    private final Map<String, Object> dimension = new LinkedHashMap<String, Object>();
    private final Map<String, Object> metric = new LinkedHashMap<String, Object>();
    private final Map<String, Object> windowSummary = new LinkedHashMap<String, Object>();
    private String summaryText;
    /** false 时只记表不外发（如 GRACEFUL_SHUTDOWN 的 info 级下线）。 */
    private boolean notify = true;

    public AlertSignal(String ruleKey, String dedupKey, boolean breach, String severity) {
        this.ruleKey = ruleKey;
        this.dedupKey = dedupKey;
        this.breach = breach;
        this.severity = severity;
    }

    public AlertSignal dimension(String key, Object value) {
        if (value != null) {
            dimension.put(key, value);
        }
        return this;
    }

    public AlertSignal metric(String key, Object value) {
        if (value != null) {
            metric.put(key, value);
        }
        return this;
    }

    public AlertSignal window(String key, Object value) {
        if (value != null) {
            windowSummary.put(key, value);
        }
        return this;
    }

    public AlertSignal summary(String text) {
        this.summaryText = text;
        return this;
    }

    public AlertSignal withoutNotify() {
        this.notify = false;
        return this;
    }

    public String getRuleKey() {
        return ruleKey;
    }

    public String getDedupKey() {
        return dedupKey;
    }

    public boolean isBreach() {
        return breach;
    }

    public String getSeverity() {
        return severity;
    }

    public Map<String, Object> getDimension() {
        return dimension;
    }

    public Map<String, Object> getMetric() {
        return metric;
    }

    public Map<String, Object> getWindowSummary() {
        return windowSummary;
    }

    public String getSummaryText() {
        return summaryText;
    }

    public boolean isNotify() {
        return notify;
    }
}
