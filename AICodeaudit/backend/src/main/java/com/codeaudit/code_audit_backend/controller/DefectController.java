package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.audit.ai.DefectScreeningPolicy;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import com.codeaudit.code_audit_backend.component.ComponentScanQueryService;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.fasterxml.jackson.databind.JsonNode;
import lombok.RequiredArgsConstructor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api/defects")
@RequiredArgsConstructor
public class DefectController {

    private static final Logger logger = LoggerFactory.getLogger(DefectController.class);

    private final VulnerabilityService vulnerabilityService;
    private final ComponentScanQueryService componentScanQueryService;
    private final ProjectConfigService projectConfigService;
    private final AuditTaskRepository auditTaskRepository;

    @GetMapping
    public ResponseEntity<Map<String, Object>> getDefects(@RequestParam(required = false) Long projectId,
                                                          @RequestParam(required = false) Long taskId,
                                                          @RequestParam(required = false) String engine,
                                                          @RequestParam(required = false) Integer page,
                                                          @RequestParam(required = false) Integer size,
                                                          @RequestParam(required = false, defaultValue = "false")
                                                          boolean groupByFinding) {
        logger.info("Received request for defects with projectId: {}", projectId);

        if (projectId == null) {
            logger.warn("Invalid request: projectId is null");
            return ResponseEntity.badRequest().build();
        }

        String resolvedEngine = resolveEngine(projectId, engine);
        Long resolvedTaskId = resolveTaskId(projectId, taskId, resolvedEngine);

        List<VulnerabilityDTO> vulnerabilities;
        Map<String, Long> byType;
        long total;
        boolean paged = page != null;
        if (paged) {
            if (groupByFinding) {
                // finding 级去重（16678/16652 案例）：同漏洞编号折叠为代表行+chainCount，
                // 分页/总数/类型聚合均按组计
                com.codeaudit.code_audit_backend.dto.VulnerabilityPageDTO pageData = vulnerabilityService
                        .getVulnerabilityPageGrouped(projectId, resolvedTaskId, resolvedEngine, page,
                                size == null ? 500 : size);
                vulnerabilities = pageData.getItems();
                byType = pageData.getByType();
                total = pageData.getTotal();
            } else {
                // 分页模式：总数 + 类型聚合走查询，defects 只含当前页切片——大结果集响应提速
                com.codeaudit.code_audit_backend.dto.VulnerabilityPageDTO pageData = vulnerabilityService
                        .getVulnerabilityPage(projectId, resolvedTaskId, resolvedEngine, page,
                                size == null ? 500 : size);
                vulnerabilities = pageData.getItems();
                byType = pageData.getByType();
                total = pageData.getTotal();
            }
            logger.info("Found {} code defects (page={}, groupByFinding={}) for projectId: {} (SCA excluded)",
                    total, page, groupByFinding, projectId);
        } else {
            // 从漏洞服务获取漏洞数据
            logger.info("Fetching vulnerabilities for projectId: {}", projectId);
            vulnerabilities = vulnerabilityService
                    .getVulnerabilitiesByFilter(projectId, resolvedTaskId, resolvedEngine, null, null)
                    .stream()
                    .filter(v -> !"SCA".equalsIgnoreCase(v.getType()))
                    .collect(Collectors.toList());
            if (groupByFinding) {
                vulnerabilities = groupDtosByFinding(vulnerabilities);
            }
            logger.info("Found {} code defects (groupByFinding={}) for projectId: {} (SCA excluded)",
                    vulnerabilities.size(), groupByFinding, projectId);
            byType = vulnerabilities.stream()
                    .collect(Collectors.groupingBy(
                            v -> v.getType() != null ? v.getType() : "unknown",
                            Collectors.counting()));
            total = vulnerabilities.size();
        }

        // 转换为前端期望的格式
        List<Map<String, Object>> defects = vulnerabilities.stream()
                .map(v -> toDefectRow(v, paged))
                .collect(Collectors.toList());

        // 统计总缺陷数量
        logger.info("Defect statistics - Total: {}, By Type: {}", total, byType);

        // 构建响应数据
        Map<String, Object> response = new java.util.HashMap<>();
        response.put("total", total);
        response.put("byType", byType);
        response.put("defects", defects);
        if (paged) {
            response.put("page", page);
            response.put("size", size == null ? 500 : size);
        }
        response.put("componentSummary", componentScanQueryService.getComponentSummary(projectId, resolvedTaskId, resolvedEngine));
        response.put("taskId", resolvedTaskId);
        response.put("engine", resolvedEngine);
        response.put("projectEngine", resolvedEngine);
        // 漏洞甄别口径（DefectScreeningPolicy）：前端据此决定「需 LLM 鉴别的 SAST 候选」与
        // 未鉴别条目是否展示——关闭 AI 审计时隐藏候选；开启时列表/看板只显示已鉴别（是/不是漏洞）。
        // 接口层不默认过滤：本接口另被 AI 审计页/代码审计页共用，过滤会让工作台选不到待审条目。
        response.put("aiAuditEnabled", isAiAuditEnabled(projectId));
        response.put("scanFinishedAt", resolvedTaskId != null
                ? auditTaskRepository.findById(resolvedTaskId)
                        .map(t -> t.getEndTime() != null ? t.getEndTime().toString() : null)
                        .orElse(null)
                : null);

        logger.info("Returning defect data for projectId: {}", projectId);
        return ResponseEntity.ok(response);
    }

    /**
     * 漏洞行 → 前端格式（全量与分页共用）。
     * 分页模式剔除 callGraph（单行平均 30KB+，占响应绝大头）——
     * 选中漏洞时由 GET /{id}/callGraph 按需拉取；全量模式保留兼容既有消费方。
     */
    private static Map<String, Object> toDefectRow(VulnerabilityDTO vulnerability, boolean omitCallGraph) {
        Map<String, Object> defect = new java.util.HashMap<>();
        defect.put("id", vulnerability.getId());
        defect.put("projectId", vulnerability.getProjectId());
        defect.put("severity", vulnerability.getSeverity() != null ? vulnerability.getSeverity().toUpperCase() : "");
        defect.put("ruleName", vulnerability.getDescription());
        defect.put("name", vulnerability.getName());
        defect.put("ruleType", vulnerability.getType());
        defect.put("methodName", vulnerability.getMethodName() != null ? vulnerability.getMethodName() : ""); // 从vulnerability中可能无法直接获取方法名
        defect.put("className", vulnerability.getFile());
        defect.put("lineNumber", vulnerability.getLine() != null ? vulnerability.getLine() : ""); // 从vulnerability中可能无法直接获取行号
        defect.put("sourceCode", ""); // 从vulnerability中可能无法直接获取源代码
        defect.put("status", vulnerability.getStatus());
        defect.put("createTime", vulnerability.getDetectedTime() != null ? vulnerability.getDetectedTime().toString() : "");
        // 返回所有数据库字段
        defect.put("file", vulnerability.getFile());
        defect.put("recommendation", vulnerability.getRecommendation());
        defect.put("sourceLink", vulnerability.getSourceLink());
        if (!omitCallGraph) {
            defect.put("callGraph", vulnerability.getCallGraph());
            // pathChains 同为大字段（逐链污点轨迹），仅「项目漏洞列表」页消费（全量模式）；
            // 分页模式随 callGraph 一并剔除
            defect.put("pathChains", vulnerability.getPathChains());
        }
        defect.put("hit", vulnerability.getHit());
        defect.put("proofStatus", vulnerability.getProofStatus());
        defect.put("confidenceScore", vulnerability.getConfidenceScore());
        defect.put("findingFingerprint", vulnerability.getFindingFingerprint());
        // 前端内存整改 P2（§5.1）：分页模式剥离 aiAuditResult 长字段（与 callGraph 同构，
        // 完整报告选中时经 GET /{id}/audit-detail 按需拉取）；结论标签/复核码用轻量字段支撑
        if (omitCallGraph) {
            defect.put("reviewReasonCode", extractReviewReasonCode(vulnerability.getAiAuditResult()));
        } else {
            defect.put("aiAuditResult", vulnerability.getAiAuditResult());
        }
        defect.put("aiAuditConclusion", vulnerability.getAiAuditConclusion());
        defect.put("findingId", vulnerability.getFindingId());
        defect.put("vulnNo", vulnerability.getVulnNo());
        defect.put("diffStatus", vulnerability.getDiffStatus());
        defect.put("aiSuggestedStatus", vulnerability.getAiSuggestedStatus());
        // 多路径污点统计（来自最新证据的 scoreBreakdown；无证据为 null，前端按单路径展示）
        defect.put("pathTotal", vulnerability.getPathTotal());
        defect.put("pathCompleted", vulnerability.getPathCompleted());
        defect.put("pathSinkConfirmed", vulnerability.getPathSinkConfirmed());
        defect.put("engine", vulnerability.getEngine());
        defect.put("discoverySource", vulnerability.getDiscoverySource() != null ? vulnerability.getDiscoverySource() : "SAST");
        // 是否「需 LLM 鉴别的 SAST 候选」（控制缺失型，SAST 文本级检测器产出）——
        // 与编排器准入旁路（HitDefectAuditOrchestrator#isControlParadigmCandidate）同源判定
        defect.put("requiresLlmScreening", DefectScreeningPolicy.requiresLlmScreening(
                vulnerability.getType(), vulnerability.getDiscoverySource()));
        // TODO-159：VARIANT_OF 锚行变体数（合并开关开启的列表口径填充；null=无变体）
        defect.put("variantCount", vulnerability.getVariantCount());
        defect.put("degradationReason", vulnerability.getDegradationReason());
        defect.put("entryReach", vulnerability.getEntryReach());
        // finding 级去重（groupByFinding）时代表行携带同漏洞编号折叠的链路行数
        defect.put("chainCount", vulnerability.getChainCount());
        // TODO-138：Web 输入源标记——此白名单遗漏曾导致列表行不带标记，前端全按 UNKNOWN、筛选「有 Web 输入源」恒空
        defect.put("inputSourceMark", vulnerability.getInputSourceMark());
        defect.put("inputSourceCategories", vulnerability.getInputSourceCategories());
        // HTTP 请求面板兜底：入口清单路由事实（无请求包时生成未验证路由模板）+ 请求包可得性状态码。
        // 轻量字段（每行至多 32 条路由、一个状态串），随列表行下发，各复用页面不必再逐行取详情。
        defect.put("routeEvidence", vulnerability.getRouteEvidence());
        defect.put("httpRequestStatus", vulnerability.getHttpRequestStatus());
        return defect;
    }

    /** 全量模式下按 finding 折叠 DTO（代表=最小 id；回填 chainCount；保持原相对顺序）。 */
    private static List<VulnerabilityDTO> groupDtosByFinding(List<VulnerabilityDTO> vulnerabilities) {
        List<Object[]> lightRows = new java.util.ArrayList<Object[]>(vulnerabilities.size());
        Map<Long, VulnerabilityDTO> byId = new java.util.HashMap<Long, VulnerabilityDTO>();
        for (VulnerabilityDTO dto : vulnerabilities) {
            lightRows.add(new Object[]{dto.getId(), dto.getFindingId(), dto.getFindingFingerprint(), dto.getType()});
            byId.put(dto.getId(), dto);
        }
        List<com.codeaudit.code_audit_backend.service.DefectFindingGrouper.FindingGroup> groups =
                com.codeaudit.code_audit_backend.service.DefectFindingGrouper.groupLightRows(lightRows);
        List<VulnerabilityDTO> merged = new java.util.ArrayList<VulnerabilityDTO>(groups.size());
        for (com.codeaudit.code_audit_backend.service.DefectFindingGrouper.FindingGroup group : groups) {
            VulnerabilityDTO rep = byId.get(group.getRepresentativeId());
            if (rep != null) {
                rep.setChainCount(group.getChainCount());
                merged.add(rep);
            }
        }
        return merged;
    }

    /**
     * 单条漏洞大字段按需拉取：列表分页行不含 callGraph/pathChains，选中/展开路径时才取。
     * includeSiblingChains=1 时聚合同 finding 兄弟链路到 mapperCallerGraph.chains
     * （上限 20 条，truncated 标注），配合列表 finding 去重：一条代表行展开看到全部链。
     */
    @GetMapping("/{id:[0-9]+}/callGraph")
    public ResponseEntity<Map<String, Object>> getDefectCallGraph(
            @PathVariable Long id,
            @RequestParam(required = false, defaultValue = "false") boolean includeSiblingChains) {
        try {
            VulnerabilityDTO vulnerability = vulnerabilityService.getVulnerabilityDetail(id);
            if (includeSiblingChains && vulnerability.getCallGraph() != null
                    && !vulnerability.getCallGraph().trim().isEmpty()) {
                List<String> siblings = vulnerabilityService.findSiblingCallGraphs(id, SIBLING_CHAIN_LIMIT);
                // 兄弟链路已按上限取过：另有总数才能标注「还有更多」
                long totalSiblings = vulnerabilityService.countSiblingCallGraphs(id);
                if (!siblings.isEmpty()) {
                    vulnerability.setCallGraph(com.codeaudit.code_audit_backend.audit.ai.AuditTargetGrouper
                            .appendChainsToCallGraphJson(vulnerability.getCallGraph(), siblings,
                                    SIBLING_CHAIN_LIMIT, totalSiblings));
                }
            }
            Map<String, Object> body = new java.util.HashMap<>();
            body.put("id", vulnerability.getId());
            body.put("callGraph", vulnerability.getCallGraph());
            body.put("pathChains", vulnerability.getPathChains());
            return ResponseEntity.ok(body);
        } catch (Exception e) {
            logger.warn("Fetch callGraph failed for defect {}: {}", id, e.getMessage());
            return ResponseEntity.notFound().build();
        }
    }

    /** 兄弟链路聚合上限：多路径子行展示上限（与 per-sink-path-cap 同量级）。 */
    private static final int SIBLING_CHAIN_LIMIT = 20;

    /**
     * 单条漏洞 AI 审计详情按需拉取（前端内存整改 P2，§5.1）：列表分页行剥离
     * aiAuditResult/httpRequests 大字段后，选中漏洞时经此端点补齐。
     */
    @GetMapping("/{id:[0-9]+}/audit-detail")
    public ResponseEntity<Map<String, Object>> getDefectAuditDetail(@PathVariable Long id) {
        try {
            VulnerabilityDTO vulnerability = vulnerabilityService.getVulnerabilityDetail(id);
            Map<String, Object> body = new java.util.HashMap<>();
            body.put("id", vulnerability.getId());
            body.put("aiAuditResult", vulnerability.getAiAuditResult());
            body.put("aiAuditConclusion", vulnerability.getAiAuditConclusion());
            body.put("reviewReasonCode", extractReviewReasonCode(vulnerability.getAiAuditResult()));
            body.put("httpRequests", vulnerability.getHttpRequests());
            // 选中行的请求包可得性状态与路由事实随详情一并下发（面板无包时按原因说明 / 路由模板兜底）
            body.put("httpRequestStatus", vulnerability.getHttpRequestStatus());
            body.put("routeEvidence", vulnerability.getRouteEvidence());
            return ResponseEntity.ok(body);
        } catch (Exception e) {
            logger.warn("Fetch audit detail failed for defect {}: {}", id, e.getMessage());
            return ResponseEntity.notFound().build();
        }
    }

    /**
     * 轻量复核分桶码：从 aiAuditResult 守门 JSON 提取 review_reason_code；
     * 无码但结论为「需要人工复核」= 模型自请复核 → MODEL_UNCERTAIN（与前端
     * extractReviewReasonCode 同一契约，见 frontend/src/utils/aiAuditContent.ts）。
     */
    private static String extractReviewReasonCode(String aiAuditResult) {
        if (aiAuditResult == null || aiAuditResult.trim().isEmpty()) {
            return null;
        }
        // 与前端 parseAiAuditResult 一致：剥 <think> 段与 Markdown 代码围栏后按 JSON 解析
        String body = aiAuditResult.replaceAll("(?is)<think(?:ing)?\\b[^>]*>.*?</think(?:ing)?>", "")
                .replaceAll("(?is)^```[a-zA-Z]*\\s*", "")
                .replaceAll("(?is)```$", "")
                .trim();
        if (body.startsWith("{")) {
            try {
                JsonNode root = new com.fasterxml.jackson.databind.ObjectMapper().readTree(body);
                JsonNode code = root.get("review_reason_code");
                if (code != null && !code.isNull() && !code.asText().trim().isEmpty()) {
                    return code.asText().trim();
                }
            } catch (Exception ignore) {
                // 非 JSON 落入文本回退
            }
        }
        if (body.contains("人工复核")) {
            return "MODEL_UNCERTAIN";
        }
        return null;
    }

    private String resolveEngine(Long projectId, String engine) {
        if (engine != null && !engine.trim().isEmpty()) {
            return AnalysisEngineCodes.normalize(engine);
        }
        ProjectConfigDTO config = projectConfigService.getProjectConfigByProjectId(projectId);
        if (config != null) {
            return AnalysisEngineCodes.normalize(config.getEngine());
        }
        return AnalysisEngineCodes.INTERNAL;
    }

    /** 项目 AI 审计总开关（NULL 按开启，与 ProjectConfigServiceImpl 读取归一化同口径）。 */
    private boolean isAiAuditEnabled(Long projectId) {
        ProjectConfigDTO config = projectConfigService.getProjectConfigByProjectId(projectId);
        return config == null || !Boolean.FALSE.equals(config.getAiAuditEnabled());
    }

    private Long resolveTaskId(Long projectId, Long taskId, String engine) {
        if (taskId != null) {
            return taskId;
        }
        if (projectId == null) {
            return null;
        }
        Map<String, Object> summary = componentScanQueryService.getComponentSummary(projectId, null, engine);
        Object value = summary.get("taskId");
        return value instanceof Long ? (Long) value : null;
    }
}
