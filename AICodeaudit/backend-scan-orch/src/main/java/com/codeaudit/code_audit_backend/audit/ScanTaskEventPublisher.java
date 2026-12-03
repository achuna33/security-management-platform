package com.codeaudit.code_audit_backend.audit;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.stereotype.Service;

import lombok.RequiredArgsConstructor;

/**
 * 扫描任务生命周期进程内事件发布器。
 *
 * <p>发布为旁路：任何失败（含同步监听者抛出的异常，默认会传播回 publishEvent 调用方）
 * 都在本方法内吞掉并记日志，确保不影响扫描任务完成主流程——与 SBOM 发布、
 * Security Agent 自动派发的容错口径一致。
 */
@Service
@RequiredArgsConstructor
public class ScanTaskEventPublisher {

    private static final Logger log = LoggerFactory.getLogger(ScanTaskEventPublisher.class);

    private final ApplicationEventPublisher applicationEventPublisher;

    /** 发布扫描成功事件；绝不外抛。taskId/projectId 缺失时静默跳过。 */
    public void taskSucceeded(Long taskId, Long projectId) {
        taskSucceeded(taskId, projectId, null);
    }

    /** 同上，携带任务触发源（audit_tasks.trigger_source）：监听器据此区分前置扫描与普通扫描。 */
    public void taskSucceeded(Long taskId, Long projectId, String triggerSource) {
        if (taskId == null || projectId == null) {
            return;
        }
        try {
            applicationEventPublisher.publishEvent(
                    new ScanTaskSucceededEvent(this, taskId, projectId, triggerSource));
        } catch (Exception ex) {
            log.warn("ScanTaskSucceededEvent 发布失败 taskId={}: {}", taskId, ex.getMessage());
        }
    }
}
