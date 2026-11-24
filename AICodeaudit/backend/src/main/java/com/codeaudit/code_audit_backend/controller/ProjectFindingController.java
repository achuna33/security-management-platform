package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.audit.ai.DefectScreeningPolicy;
import com.codeaudit.code_audit_backend.dto.AddFindingCommentRequest;
import com.codeaudit.code_audit_backend.dto.AssignFindingRequest;
import com.codeaudit.code_audit_backend.dto.BatchUpdateFindingResult;
import com.codeaudit.code_audit_backend.dto.BatchUpdateFindingStatusRequest;
import com.codeaudit.code_audit_backend.dto.FindingActivityLogDTO;
import com.codeaudit.code_audit_backend.dto.FindingCommentDTO;
import com.codeaudit.code_audit_backend.dto.OpsMetricsResponse;
import com.codeaudit.code_audit_backend.dto.ProjectFindingDTO;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.dto.RetireEngineFindingsRequest;
import com.codeaudit.code_audit_backend.dto.UpdateFindingSeverityRequest;
import com.codeaudit.code_audit_backend.dto.UpdateFindingStatusRequest;
import com.codeaudit.code_audit_backend.finding.EngineRetireResult;
import com.codeaudit.code_audit_backend.finding.FindingBackfillService;
import com.codeaudit.code_audit_backend.finding.FindingDiffService;
import com.codeaudit.code_audit_backend.finding.FindingMergeResult;
import com.codeaudit.code_audit_backend.finding.FindingMergeService;
import com.codeaudit.code_audit_backend.finding.FindingQueryService;
import com.codeaudit.code_audit_backend.finding.FindingTriageService;
import com.codeaudit.code_audit_backend.finding.OpsMetricsService;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/projects/{projectId}")
@RequiredArgsConstructor
public class ProjectFindingController {

    private final OpsMetricsService opsMetricsService;
    private final FindingDiffService findingDiffService;
    private final FindingQueryService findingQueryService;
    private final FindingTriageService findingTriageService;
    private final FindingBackfillService findingBackfillService;
    private final FindingMergeService findingMergeService;
    private final ProjectConfigService projectConfigService;
    private final com.codeaudit.code_audit_backend.repository.VulnerabilityRepository vulnerabilityRepository;

    @GetMapping("/ops-metrics")
    public ResponseEntity<OpsMetricsResponse> getOpsMetrics(
            @PathVariable Long projectId,
            @RequestParam(required = false) Long taskId,
            @RequestParam(required = false) String engine) {
        return ResponseEntity.ok(opsMetricsService.getProjectMetrics(
                projectId, taskId, resolveEngine(projectId, engine)));
    }

    @GetMapping("/findings")
    public ResponseEntity<Map<String, Object>> listFindings(
            @PathVariable Long projectId,
            @RequestParam(required = false) String kind,
            @RequestParam(required = false) String status,
            @RequestParam(required = false) String severity,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size) {
        Map<String, Object> body = findingQueryService.listFindings(projectId, kind, status, severity, page, size);
        markRequiresLlmScreening(body.get("items"));
        // 漏洞甄别口径（DefectScreeningPolicy）：看板据此决定「需 LLM 鉴别的 SAST 候选」与
        // 未鉴别条目是否展示；NULL 按开启，与 ProjectConfigServiceImpl 读取归一化同口径
        ProjectConfigDTO config = projectConfigService.getProjectConfigByProjectId(projectId);
        body.put("aiAuditEnabled", config == null || !Boolean.FALSE.equals(config.getAiAuditEnabled()));
        return ResponseEntity.ok(body);
    }

    /**
     * 台账甄别标记：当页台账行是否「需 LLM 鉴别的 SAST 候选」。台账实体不存漏洞类型，
     * 按当页 findingId 批量回查漏洞行（任一链路行命中即算）——与编排器准入旁路同源判定。
     */
    @SuppressWarnings("unchecked")
    private void markRequiresLlmScreening(Object items) {
        if (!(items instanceof List)) {
            return;
        }
        List<ProjectFindingDTO> dtos = (List<ProjectFindingDTO>) items;
        java.util.Set<Long> findingIds = new java.util.HashSet<>();
        for (ProjectFindingDTO dto : dtos) {
            if (dto != null && dto.getId() != null) {
                findingIds.add(dto.getId());
            }
        }
        java.util.Set<Long> flagged = new java.util.HashSet<>();
        if (!findingIds.isEmpty()) {
            for (Object[] row : vulnerabilityRepository.findScreeningRowsByFindingIds(findingIds)) {
                if (row != null && row[0] != null && DefectScreeningPolicy.requiresLlmScreening(
                        (String) row[1], (String) row[2])) {
                    flagged.add(((Number) row[0]).longValue());
                }
            }
        }
        for (ProjectFindingDTO dto : dtos) {
            if (dto != null) {
                dto.setRequiresLlmScreening(dto.getId() != null && flagged.contains(dto.getId()));
            }
        }
    }

    @GetMapping("/findings/pending-auto-close")
    public ResponseEntity<List<ProjectFindingDTO>> listPendingAutoClose(@PathVariable Long projectId) {
        return ResponseEntity.ok(findingQueryService.listPendingAutoClose(projectId));
    }

    @GetMapping("/findings/diff")
    public ResponseEntity<Map<String, Object>> getFindingDiff(
            @PathVariable Long projectId,
            @RequestParam Long baseTaskId,
            @RequestParam Long targetTaskId) {
        try {
            return ResponseEntity.ok(findingDiffService.diff(projectId, baseTaskId, targetTaskId));
        } catch (FindingDiffService.FindingDiffException ex) {
            return ResponseEntity.status(ex.getStatus()).build();
        }
    }

    @PostMapping("/findings/backfill")
    public ResponseEntity<FindingMergeResult> backfillFindings(
            @PathVariable Long projectId,
            @RequestParam(required = false) Long taskId) {
        return ResponseEntity.ok(findingBackfillService.backfillProject(projectId, taskId));
    }

    /**
     * 处置已下线引擎遗留的台账发现（引擎切换历史数据清理）：
     * 把指定引擎的 open/confirmed SAST 台账转为 fixed_candidate（resolution=engine_switch）。
     * 用于项目引擎切换发生在该机制上线之前的存量回补。
     */
    @PostMapping("/findings/retire-engine")
    public ResponseEntity<Map<String, Object>> retireEngineFindings(
            @PathVariable Long projectId,
            @RequestBody RetireEngineFindingsRequest request) {
        String retiredEngine = request != null ? request.getEngine() : null;
        if (!StringUtils.hasText(retiredEngine)) {
            Map<String, Object> error = new HashMap<String, Object>();
            error.put("error", "必须指定要处置的引擎（engine）");
            return ResponseEntity.badRequest().body(error);
        }
        String normalized = AnalysisEngineCodes.normalize(retiredEngine);
        String currentEngine = resolveEngine(projectId, null);
        if (normalized.equals(currentEngine)) {
            Map<String, Object> error = new HashMap<String, Object>();
            error.put("error", "引擎 " + normalized + " 仍是项目当前引擎，拒绝处置");
            return ResponseEntity.badRequest().body(error);
        }
        EngineRetireResult result = findingMergeService.retireEngineFindings(
                projectId, normalized, currentEngine, "manual-retire");
        Map<String, Object> body = new HashMap<String, Object>();
        body.put("projectId", result.getProjectId());
        body.put("retiredEngine", result.getRetiredEngine());
        body.put("nextEngine", result.getNextEngine());
        body.put("retired", result.getRetired());
        return ResponseEntity.ok(body);
    }

    @GetMapping("/findings/{findingId}")
    public ResponseEntity<ProjectFindingDTO> getFinding(
            @PathVariable Long projectId,
            @PathVariable Long findingId) {
        return ResponseEntity.ok(findingQueryService.getFinding(projectId, findingId));
    }

    @PatchMapping("/findings/{findingId}/status")
    public ResponseEntity<ProjectFindingDTO> updateFindingStatus(
            @PathVariable Long projectId,
            @PathVariable Long findingId,
            @RequestBody UpdateFindingStatusRequest request,
            Authentication authentication) {
        try {
            return ResponseEntity.ok(findingTriageService.updateFindingStatus(
                    projectId, findingId, request, resolveOperator(authentication)));
        } catch (FindingTriageService.FindingTriageException ex) {
            return ResponseEntity.status(ex.getStatus()).build();
        }
    }

    @PatchMapping("/findings/{findingId}/severity")
    public ResponseEntity<ProjectFindingDTO> updateFindingSeverity(
            @PathVariable Long projectId,
            @PathVariable Long findingId,
            @RequestBody UpdateFindingSeverityRequest request,
            Authentication authentication) {
        try {
            return ResponseEntity.ok(findingTriageService.updateFindingSeverity(
                    projectId, findingId, request, resolveOperator(authentication)));
        } catch (FindingTriageService.FindingTriageException ex) {
            return ResponseEntity.status(ex.getStatus()).build();
        }
    }

    @PatchMapping("/findings/{findingId}/assign")
    public ResponseEntity<ProjectFindingDTO> assignFinding(
            @PathVariable Long projectId,
            @PathVariable Long findingId,
            @RequestBody AssignFindingRequest request,
            Authentication authentication) {
        try {
            return ResponseEntity.ok(findingTriageService.assign(
                    projectId, findingId, request, resolveOperator(authentication)));
        } catch (FindingTriageService.FindingTriageException ex) {
            return ResponseEntity.status(ex.getStatus()).build();
        }
    }

    @PostMapping("/findings/{findingId}/comments")
    public ResponseEntity<FindingCommentDTO> addComment(
            @PathVariable Long projectId,
            @PathVariable Long findingId,
            @RequestBody AddFindingCommentRequest request,
            Authentication authentication) {
        try {
            return ResponseEntity.ok(findingTriageService.addComment(
                    projectId, findingId, request, resolveOperator(authentication), null));
        } catch (FindingTriageService.FindingTriageException ex) {
            return ResponseEntity.status(ex.getStatus()).build();
        }
    }

    @GetMapping("/findings/{findingId}/activity")
    public ResponseEntity<List<FindingActivityLogDTO>> listActivity(
            @PathVariable Long projectId,
            @PathVariable Long findingId) {
        return ResponseEntity.ok(findingQueryService.listActivity(projectId, findingId));
    }

    @GetMapping("/findings/{findingId}/comments")
    public ResponseEntity<List<FindingCommentDTO>> listComments(
            @PathVariable Long projectId,
            @PathVariable Long findingId) {
        return ResponseEntity.ok(findingQueryService.listComments(projectId, findingId));
    }

    @PostMapping("/findings/batch-status")
    public ResponseEntity<BatchUpdateFindingResult> batchUpdateStatus(
            @PathVariable Long projectId,
            @RequestBody BatchUpdateFindingStatusRequest request,
            Authentication authentication) {
        try {
            return ResponseEntity.ok(findingTriageService.batchUpdateStatus(
                    projectId, request, resolveOperator(authentication)));
        } catch (FindingTriageService.FindingTriageException ex) {
            return ResponseEntity.status(ex.getStatus()).build();
        }
    }

    @PostMapping("/findings/{findingId}/accept-ai-suggestion")
    public ResponseEntity<ProjectFindingDTO> acceptAiSuggestion(
            @PathVariable Long projectId,
            @PathVariable Long findingId,
            Authentication authentication) {
        try {
            return ResponseEntity.ok(findingTriageService.acceptAiSuggestion(
                    projectId, findingId, resolveOperator(authentication)));
        } catch (FindingTriageService.FindingTriageException ex) {
            return ResponseEntity.status(ex.getStatus()).build();
        }
    }

    @PostMapping("/findings/{findingId}/confirm-auto-close")
    public ResponseEntity<ProjectFindingDTO> confirmAutoClose(
            @PathVariable Long projectId,
            @PathVariable Long findingId,
            Authentication authentication) {
        try {
            return ResponseEntity.ok(findingTriageService.confirmAutoClose(
                    projectId, findingId, resolveOperator(authentication)));
        } catch (FindingTriageService.FindingTriageException ex) {
            return ResponseEntity.status(ex.getStatus()).build();
        }
    }

    @PostMapping("/findings/{findingId}/reject-auto-close")
    public ResponseEntity<ProjectFindingDTO> rejectAutoClose(
            @PathVariable Long projectId,
            @PathVariable Long findingId,
            Authentication authentication) {
        try {
            return ResponseEntity.ok(findingTriageService.rejectAutoClose(
                    projectId, findingId, resolveOperator(authentication)));
        } catch (FindingTriageService.FindingTriageException ex) {
            return ResponseEntity.status(ex.getStatus()).build();
        }
    }

    private String resolveOperator(Authentication authentication) {
        return authentication != null ? authentication.getName() : "api";
    }

    private String resolveEngine(Long projectId, String engine) {
        if (engine != null && !engine.trim().isEmpty()) {
            return AnalysisEngineCodes.normalize(engine);
        }
        ProjectConfigDTO config = projectConfigService.getProjectConfigByProjectId(projectId);
        return config != null
                ? AnalysisEngineCodes.normalize(config.getEngine())
                : AnalysisEngineCodes.INTERNAL;
    }
}
