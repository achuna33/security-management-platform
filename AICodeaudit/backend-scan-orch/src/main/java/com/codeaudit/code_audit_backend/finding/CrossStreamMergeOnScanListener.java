package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.audit.ScanTaskSucceededEvent;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

/**
 * TODO-159/A1：扫描成功后自动触发跨引擎发现合并。
 * <p>
 * 行为契约：
 * <ul>
 *   <li>准入跟随合并开关 {@code ai.audit.cross-stream-merge-enabled}（默认 false）——
 *       关闭时零操作（现状等价）；</li>
 *   <li>合并幂等（INV-A6）且不删行，重复触发无副作用；</li>
 *   <li>整体 try/catch：任何异常不得传播回事件发布方（扫描完成主流程）。</li>
 * </ul>
 * 与手动端点（POST /api/ai-audit/cross-stream-merge/{projectId}）同源同语义。
 */
@Component
public class CrossStreamMergeOnScanListener {

    private static final Logger log = LoggerFactory.getLogger(CrossStreamMergeOnScanListener.class);

    private final CrossStreamMergeService crossStreamMergeService;

    @Autowired
    public CrossStreamMergeOnScanListener(CrossStreamMergeService crossStreamMergeService) {
        this.crossStreamMergeService = crossStreamMergeService;
    }

    @EventListener
    public void onScanTaskSucceeded(ScanTaskSucceededEvent event) {
        if (event == null || event.getProjectId() == null || !crossStreamMergeService.isEnabled()) {
            return;
        }
        try {
            CrossStreamMergeService.MergeResult result =
                    crossStreamMergeService.mergeProject(event.getProjectId());
            if (result.getMergedGroups() > 0 || result.getHybridRowsWritten() > 0) {
                log.info("扫描后自动跨引擎合并 projectId={} taskId={} mergedGroups={} hybridWritten={} entries={}",
                        event.getProjectId(), event.getTaskId(), result.getMergedGroups(),
                        result.getHybridRowsWritten(), result.getEvidenceEntriesAppended());
            }
        } catch (Exception ex) {
            log.warn("扫描后自动跨引擎合并失败（不影响扫描主流程）projectId={}: {}",
                    event.getProjectId(), ex.getMessage());
        }
    }
}
