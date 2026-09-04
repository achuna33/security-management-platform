package com.codeaudit.code_audit_backend.audit.cpg.taint;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ConfidenceDistributionMonitorTest {

    @Test
    void distributionBucketsAndAlertingFollowTheThresholds() {
        ConfidenceDistributionMonitor monitor = new ConfidenceDistributionMonitor(3, 0.9d);
        // 10 条带分数：9 条满分 → 满分占比 90%，不超过阈值（>0.9 才告警）
        for (int i = 0; i < 9; i++) {
            monitor.record("rule-a", 1.0d);
        }
        monitor.record("rule-a", 0.6d);
        monitor.record("rule-a", null);
        // 另一规则：满分占比 4/4 = 100% → 告警
        for (int i = 0; i < 4; i++) {
            monitor.record("rule-b", 1.0d);
        }
        monitor.record(null, 0.2d);

        List<ConfidenceDistributionMonitor.RuleDistributionView> views = monitor.snapshot();
        assertEquals(3, views.size());
        assertEquals("(unknown)", views.get(0).ruleCode);
        assertEquals("rule-a", views.get(1).ruleCode);
        assertEquals(11, views.get(1).total);
        assertEquals(10, views.get(1).scored);
        assertEquals(1, views.get(1).unscored);
        assertEquals(9, views.get(1).fullScore);
        assertEquals(1, views.get(1).mid);
        assertEquals(0.9d, views.get(1).fullScoreRatio());

        List<String> lines = monitor.buildReportLines();
        long alerts = lines.stream().filter(line -> line.contains("[ALERT]")).count();
        assertEquals(1, alerts);
        assertTrue(lines.stream().anyMatch(line -> line.contains("[ALERT]") && line.contains("rule-b")));
    }

    @Test
    void alertRequiresMinimumSampleSize() {
        ConfidenceDistributionMonitor monitor = new ConfidenceDistributionMonitor(10, 0.9d);
        for (int i = 0; i < 5; i++) {
            monitor.record("rule-c", 1.0d);
        }

        assertTrue(monitor.buildReportLines().stream().noneMatch(line -> line.contains("[ALERT]")));
    }
}
