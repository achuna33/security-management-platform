package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.service.TaintTraceQueryService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

/**
 * 污点追踪记录查询接口。
 *
 * <p>供污点追踪检查分析使用：先通过 overview 按扫描运行/漏洞列出链统计，
 * 再通过 detail 取单条证据的完整调用链路（逐跳污点状态）与评分分解。</p>
 */
@RestController
@RequestMapping("/api/taint-trace")
@RequiredArgsConstructor
public class TaintTraceController {

    private final TaintTraceQueryService taintTraceQueryService;

    /**
     * 概览列表：每个漏洞一行（链数、贯通数、Sink 确认数、可信度等）。
     * 二选一：analysisRunId（可叠加 proofStatus 过滤）或 vulnerabilityId。
     */
    @GetMapping("/overview")
    public ResponseEntity<List<Map<String, Object>>> overview(
            @RequestParam(required = false) String analysisRunId,
            @RequestParam(required = false) Long vulnerabilityId,
            @RequestParam(required = false) String proofStatus) {
        if (vulnerabilityId != null) {
            return ResponseEntity.ok(taintTraceQueryService.overviewByVulnerability(vulnerabilityId));
        }
        if (!StringUtils.hasText(analysisRunId)) {
            return ResponseEntity.badRequest().build();
        }
        return ResponseEntity.ok(taintTraceQueryService.overviewByRun(analysisRunId, proofStatus));
    }

    /**
     * 明细：单条证据的完整调用链路（逐跳污点状态）+ 评分分解 + 原始 callGraph。
     */
    @GetMapping("/detail")
    public ResponseEntity<Map<String, Object>> detail(@RequestParam Long evidenceId) {
        Map<String, Object> detail = taintTraceQueryService.detail(evidenceId);
        return detail != null ? ResponseEntity.ok(detail) : ResponseEntity.notFound().build();
    }

    /**
     * 按漏洞编号查询污点追踪明细（免鉴权）。
     * 返回该漏洞的调用链路（逐跳污点状态）、评分分解、可信度与降级原因。
     */
    @GetMapping("/vuln/{vulnNo}")
    public ResponseEntity<Map<String, Object>> detailByVulnNo(@PathVariable String vulnNo) {
        Map<String, Object> detail = taintTraceQueryService.detailByVulnNo(vulnNo);
        return detail != null ? ResponseEntity.ok(detail) : ResponseEntity.notFound().build();
    }
}
