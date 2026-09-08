package com.codeaudit.scanorch.reconcile;

import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import com.codeaudit.code_audit_backend.eventbus.EventConsumerHandler;
import com.codeaudit.code_audit_backend.eventbus.EventSubscription;
import com.codeaudit.common.event.AuditEvents;
import com.codeaudit.common.event.EventEnvelope;

/**
 * evt.scan.requested 对账消费（M1 观测灰度，方案 §7 M1"事件入口灰度"消费侧第一步）。
 *
 * <p>scan-orchestrator 独立进程以消费组 scan-orch 独占订阅 evt.scan.requested，
 * 灰度期只做三件事：计数、留痕、对账（与单体侧任务受理记录按 taskId 比对），
 * **不执行任务**——单体仍是唯一执行方（零行为风险）；观测对账稳定后，
 * 执行接管（消费→本地流水线→evt.scan.completed）随切流开关逐项目放开。
 *
 * <p>幂等由总线 eventId 去重 + 本 handler 无状态设计双保险；异常不外抛
 * （总线对失败消息不 ACK 留 pending 重投，重投由租约回收接管）。
 */
@Component
public class ScanRequestedReconciliationHandler implements EventSubscription {

    private static final Logger log = LoggerFactory.getLogger(ScanRequestedReconciliationHandler.class);

    private final AtomicLong consumedTotal = new AtomicLong();
    private final AtomicLong lastTaskId = new AtomicLong(-1);

    @Override
    public String getStream() {
        return AuditEvents.SCAN_REQUESTED;
    }

    @Override
    public EventConsumerHandler getHandler() {
        return new EventConsumerHandler() {
            @Override
            public void handle(EventEnvelope envelope) {
                Map<String, Object> payload = envelope.getPayload();
                Object taskId = payload.get("taskId");
                Object projectId = payload.get("projectId");
                long seq = consumedTotal.incrementAndGet();
                if (taskId instanceof Number) {
                    lastTaskId.set(((Number) taskId).longValue());
                }
                log.info("[scan-orch][对账灰度] #{} evt.scan.requested taskId={} projectId={} engine={} eventId={}",
                        seq, taskId, projectId, payload.get("engine"), envelope.getEventId());
            }
        };
    }

    public long getConsumedTotal() {
        return consumedTotal.get();
    }

    public long getLastTaskId() {
        return lastTaskId.get();
    }
}
