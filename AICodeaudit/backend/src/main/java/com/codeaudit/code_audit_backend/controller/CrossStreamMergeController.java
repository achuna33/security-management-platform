package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.finding.CrossStreamMergeService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 跨引擎发现合并端点（TODO-159 / A1）：预览合并分组（dry-run）与执行合并写入。
 * <p>
 * 写入幂等（INV-A6）且不删行；开关 {@code ai.audit.cross-stream-merge-enabled} 关闭时
 * 执行端点返回 disabled（预览端点不受开关限制，供灰度前评估合并面）。
 * 鉴权：方法级 {@code @PreAuthorize}，与 ChainFusionDiagnosticsController 口径一致。
 */
@RestController
@RequestMapping("/api/ai-audit/cross-stream-merge")
@RequiredArgsConstructor
public class CrossStreamMergeController {

    private final CrossStreamMergeService crossStreamMergeService;

    /** 合并分组预览：merged/variant 分组 + 按来源统计（不写库，不受开关限制）。 */
    @GetMapping("/preview/{projectId}")
    @PreAuthorize("hasAnyRole('ADMIN','SUPER_ADMIN')")
    public ResponseEntity<Map<String, Object>> preview(@PathVariable("projectId") Long projectId) {
        CrossStreamMergeService.MergeView view = crossStreamMergeService.computeMergeView(projectId);
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        body.put("projectId", projectId);
        body.put("enabled", crossStreamMergeService.isEnabled());
        body.put("mergedGroups", view.getMergedGroups().size());
        body.put("variantGroups", view.getVariantGroups().size());
        body.put("byDiscoverySource", crossStreamMergeService.countBySource(projectId));
        body.put("merged", view.getMergedGroups());
        body.put("variants", view.getVariantGroups());
        return ResponseEntity.ok(body);
    }

    /** 执行合并写入（幂等；开关关闭时返回 disabled 不写库）。 */
    @PostMapping("/{projectId}")
    @PreAuthorize("hasAnyRole('ADMIN','SUPER_ADMIN')")
    public ResponseEntity<Map<String, Object>> merge(@PathVariable("projectId") Long projectId) {
        CrossStreamMergeService.MergeResult result = crossStreamMergeService.mergeProject(projectId);
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        body.put("projectId", projectId);
        body.put("enabled", result.isEnabled());
        body.put("mergedGroups", result.getMergedGroups());
        body.put("hybridRowsWritten", result.getHybridRowsWritten());
        body.put("evidenceEntriesAppended", result.getEvidenceEntriesAppended());
        body.put("variantGroups", result.getVariantGroups());
        return ResponseEntity.ok(body);
    }
}
