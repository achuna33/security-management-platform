package com.codeaudit.code_audit_backend.audit;

import java.util.HashMap;
import java.util.Map;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Component;

import com.codeaudit.code_audit_backend.eventbus.EventBusProperties;
import com.codeaudit.code_audit_backend.eventbus.RedisStreamEventBus;
import com.codeaudit.common.event.AuditEvents;

/**
 * evt.scan.completed 双写发布器（微服务改造 M1 事件链生产侧补全）。
 *
 * <p>与 {@link ScanRequestedDualPublisher} 同构：灰度开关
 * {@code audit.eventbus.scan-completed-dual-publish}（默认关）开启后，扫描终态
 * 即双写事件——M1 灰度期供对账（事件数 vs 任务终态数）与未来 finding-registry
 * 消费侧（evt.scan.completed → 台账合并）预演。发布为旁路，失败不影响主流程。
 *
 * <p>参数由调用方直传（不查库），避免与任务服务形成创建期循环。
 */
@Component
public class ScanCompletedDualPublisher {

    private static final Logger log = LoggerFactory.getLogger(ScanCompletedDualPublisher.class);

    private final ObjectProvider<RedisStreamEventBus> eventBusProvider;
    private final EventBusProperties eventBusProperties;
    private final ScanEventRoutingPolicy routingPolicy;

    public ScanCompletedDualPublisher(ObjectProvider<RedisStreamEventBus> eventBusProvider,
            EventBusProperties eventBusProperties, ScanEventRoutingPolicy routingPolicy) {
        this.eventBusProvider = eventBusProvider;
        this.eventBusProperties = eventBusProperties;
        this.routingPolicy = routingPolicy;
    }

    /** 双写发布入口；任何异常不外抛。 */
    public void publishIfEnabled(Long taskId, Long projectId, String status, Integer findingCount) {
        if (!eventBusProperties.isScanCompletedDualPublish()) {
            return;
        }
        if (!routingPolicy.shouldPublish(projectId)) {
            return;
        }
        RedisStreamEventBus eventBus = eventBusProvider.getIfAvailable();
        if (eventBus == null) {
            return;
        }
        try {
            Map<String, Object> payload = new HashMap<String, Object>();
            payload.put("taskId", taskId);
            payload.put("projectId", projectId);
            payload.put("status", status);
            if (findingCount != null) {
                payload.put("findingCount", findingCount);
            }
            eventBus.publish(AuditEvents.SCAN_COMPLETED, payload, String.valueOf(taskId));
        } catch (Exception ex) {
            log.warn("evt.scan.completed 双写发布失败（不影响主流程）: taskId={} err={}", taskId, ex.getMessage());
        }
    }
}
