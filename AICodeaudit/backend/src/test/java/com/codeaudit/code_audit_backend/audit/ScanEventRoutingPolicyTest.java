package com.codeaudit.code_audit_backend.audit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HashSet;
import java.util.Set;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.codeaudit.code_audit_backend.eventbus.EventBusProperties;

class ScanEventRoutingPolicyTest {

    private EventBusProperties properties;
    private ScanEventRoutingPolicy policy;

    @BeforeEach
    void setUp() {
        properties = new EventBusProperties();
        policy = new ScanEventRoutingPolicy(properties);
    }

    @Test
    void percentZeroAndHundredBoundaries() {
        properties.setScanRoutingPercent(0);
        assertFalse(policy.shouldPublish(1L));
        assertFalse(policy.shouldPublish(null));

        properties.setScanRoutingPercent(100);
        assertTrue(policy.shouldPublish(1L));
        assertTrue(policy.shouldPublish(null));
    }

    @Test
    void outOfRangeValuesAreClamped() {
        properties.setScanRoutingPercent(-10);
        assertFalse(policy.shouldPublish(42L));
        properties.setScanRoutingPercent(250);
        assertTrue(policy.shouldPublish(42L));
    }

    @Test
    void routingIsDeterministicPerProject() {
        properties.setScanRoutingPercent(50);
        boolean first = policy.shouldPublish(7L);
        for (int i = 0; i < 20; i++) {
            assertEquals(first, policy.shouldPublish(7L), "同一项目必须恒定路由");
        }
    }

    @Test
    void halfPercentRoutesRoughlyHalfOfContinuousIds() {
        properties.setScanRoutingPercent(50);
        Set<Long> ids = new HashSet<Long>();
        for (long id = 1; id <= 200; id++) {
            ids.add(id);
        }
        int published = 0;
        for (Long id : ids) {
            if (policy.shouldPublish(id)) {
                published++;
            }
        }
        // 50% 灰度下 200 个连续项目应命中 60~140（容忍哈希抖动）
        assertTrue(published >= 60 && published <= 140, "published=" + published);
    }

    @Test
    void monotonicWideningKeepsPublishedSetGrowing() {
        // 放大百分比只增不减：5% 命中的项目在 50% 下仍命中（灰度安全性）
        properties.setScanRoutingPercent(5);
        Set<Long> at5 = new HashSet<Long>();
        for (long id = 1; id <= 500; id++) {
            if (policy.shouldPublish(id)) {
                at5.add(id);
            }
        }
        properties.setScanRoutingPercent(50);
        for (Long id : at5) {
            assertTrue(policy.shouldPublish(id), "放大百分比不得回收已灰度项目: " + id);
        }
    }
}
