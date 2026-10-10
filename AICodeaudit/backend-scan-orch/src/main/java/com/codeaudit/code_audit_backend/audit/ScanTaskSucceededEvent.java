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

    private final Long taskId;
    private final Long projectId;

    public ScanTaskSucceededEvent(Object source, Long taskId, Long projectId) {
        super(source);
        this.taskId = taskId;
        this.projectId = projectId;
    }
}
