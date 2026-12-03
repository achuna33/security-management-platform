package com.codeaudit.code_audit_backend.audit;

import lombok.Getter;
import org.springframework.context.ApplicationEvent;

/**
 * 扫描任务成功完成事件（进程内）。
 *
 * <p>模块约束：scan-orch 编译期不可引用 backend 的 AI 审计编排（backend 依赖 scan-orch，
 * 反向即循环）。扫描成功后需要 backend 侧联动的能力（如自动发起漏洞 AI 审计）通过本事件解耦：
 * 单体部署时 backend 侧 {@code @EventListener} 消费；独立 scan-orch-app 部署时无监听者，
 * 发布为无害旁路。
 */
@Getter
public class ScanTaskSucceededEvent extends ApplicationEvent {

    /**
     * AI 审计工作台「发起批量审计」的前置扫描触发源（未扫描项目自动补扫 / 代码已更新先重扫，
     * 前端 BatchExecutionPanel 创建任务时写入）。这类扫描只是发起流程内部的一步：扫描成功后
     * 审计批次与入口巡检由发起方显式派发，扫描后自动派发的监听器必须跳过本触发源——
     * 否则同一动作派发两遍（自动 + 手动各建一个批次、各带一个会话）。
     */
    public static final String TRIGGER_AI_AUDIT_PRESCAN = "ai-audit-prescan";

    private final Long taskId;
    private final Long projectId;
    /** 任务触发源（audit_tasks.trigger_source）；历史调用方不传时为 null，按普通扫描处理。 */
    private final String triggerSource;

    public ScanTaskSucceededEvent(Object source, Long taskId, Long projectId) {
        this(source, taskId, projectId, null);
    }

    public ScanTaskSucceededEvent(Object source, Long taskId, Long projectId, String triggerSource) {
        super(source);
        this.taskId = taskId;
        this.projectId = projectId;
        this.triggerSource = triggerSource;
    }

    /** 触发源是否为 AI 审计发起流程内的前置扫描（{@value #TRIGGER_AI_AUDIT_PRESCAN}）。 */
    public static boolean isAiAuditPrescan(String triggerSource) {
        return triggerSource != null && TRIGGER_AI_AUDIT_PRESCAN.equals(triggerSource.trim());
    }

    public boolean isAiAuditPrescan() {
        return isAiAuditPrescan(triggerSource);
    }
}
