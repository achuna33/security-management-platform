package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.audit.codeql.CodeQlFailureClassifier;
import com.codeaudit.code_audit_backend.dto.AuditTaskDTO;
import com.codeaudit.code_audit_backend.dto.PatternCandidateDTO;
import com.codeaudit.code_audit_backend.dto.PatternGenerateRequest;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.entity.SastRule;
import com.codeaudit.code_audit_backend.entity.VulnerabilityType;
import com.codeaudit.code_audit_backend.service.PatternGenerationService;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.ProjectService;
import com.codeaudit.code_audit_backend.service.SastRuleService;
import com.codeaudit.code_audit_backend.service.VulnerabilityTypeService;
import com.codeaudit.code_audit_backend.scan.ScanPipelineService;
import com.codeaudit.code_audit_backend.scan.ScanTaskProgressBridge;
import com.codeaudit.code_audit_backend.scan.ScanTaskWaitService;
import com.codeaudit.code_audit_backend.audit.SastRuleNeo4jEngine;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.codeaudit.code_audit_backend.model.AuditTask;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.HashMap;
import java.util.ArrayList;

@RestController
@RequestMapping("/api/sast-rules")
@RequiredArgsConstructor
@Slf4j
public class SastRuleController {
    private static final String ENGINE_BUILTIN = "内置引擎";

    private final SastRuleNeo4jEngine sastRuleNeo4jEngine;
    private final ScanPipelineService scanPipelineService;
    private final ScanTaskWaitService scanTaskWaitService;
    private final ScanTaskProgressBridge scanTaskProgressBridge;
    private final ProjectConfigService projectConfigService;
    private final ProjectService projectService;
    private final SastRuleService sastRuleService;
    private final VulnerabilityTypeService vulnerabilityTypeService;
    private final PatternGenerationService patternGenerationService;
    private final ObjectMapper objectMapper;

    @PostMapping("/pattern/generate")
    public ResponseEntity<Map<String, Object>> generatePattern(@RequestBody PatternGenerateRequest request) {
        try {
            List<PatternCandidateDTO> candidates = patternGenerationService.generate(
                    request.getMode(),
                    request.getFunctionInput()
            );
            Map<String, Object> response = new HashMap<>();
            response.put("success", true);
            response.put("mode", request.getMode());
            response.put("candidates", candidates);
            return ResponseEntity.ok(response);
        } catch (Exception e) {
            Map<String, Object> error = new HashMap<>();
            error.put("success", false);
            error.put("message", "pattern生成失败: " + e.getMessage());
            return ResponseEntity.badRequest().body(error);
        }
    }

    /**
     * 检查项目是否存在漏洞记录
     * @param projectId 项目ID
     * @return 是否存在漏洞记录
     */
    @GetMapping("/check-vulnerabilities")
    public ResponseEntity<Map<String, Object>> checkVulnerabilities(@RequestParam Long projectId) {
        try {
            boolean exists = sastRuleNeo4jEngine.checkVulnerabilitiesByProjectId(projectId);
            
            // 构建响应
            Map<String, Object> response = new HashMap<>();
            response.put("success", true);
            response.put("exists", exists);
            
            return ResponseEntity.ok(response);
        } catch (Exception e) {
            // 构建错误响应
            Map<String, Object> errorResponse = new HashMap<>();
            errorResponse.put("success", false);
            errorResponse.put("message", "检查漏洞记录失败: " + e.getMessage());
            
            return ResponseEntity.status(500).body(errorResponse);
        }
    }

    /**
     * 覆盖扫描前清理：删除项目漏洞记录与 Neo4j 图数据。
     * @param projectId 项目ID
     * @return 删除结果
     */
    @DeleteMapping("/delete-vulnerabilities")
    public ResponseEntity<Map<String, Object>> deleteVulnerabilities(@RequestParam Long projectId) {
        try {
            sastRuleNeo4jEngine.prepareProjectRescan(projectId);
            projectService.updateProjectAuditCompleted(projectId, false);

            Map<String, Object> response = new HashMap<>();
            response.put("success", true);
            response.put("message", "已清除漏洞记录与 Neo4j 图数据，可重新解析与扫描");

            return ResponseEntity.ok(response);
        } catch (Exception e) {
            log.error("覆盖扫描清理失败 projectId={}: {}", projectId, e.getMessage(), e);
            Map<String, Object> errorResponse = new HashMap<>();
            errorResponse.put("success", false);
            errorResponse.put("message", "覆盖扫描清理失败: " + e.getMessage());

            return ResponseEntity.status(500).body(errorResponse);
        }
    }

    /**
     * 启动自动化审计（legacy 桥接）。
     * 默认同步等待；{@code async=true} 时立即返回 taskId。
     *
     * @deprecated 请使用 {@code POST /api/scan-tasks} + {@code GET /api/audit-tasks/{id}/progress}
     */
    @Deprecated
    @PostMapping("/auto-audit")
    public ResponseEntity<Map<String, Object>> startAutoAudit(
            @RequestParam int projectId,
            @RequestParam(required = false, defaultValue = "false") boolean async,
            @RequestParam(required = false, defaultValue = "false") boolean wait) {
        try {
            ProjectConfigDTO projectConfig = projectConfigService.getProjectConfigByProjectId((long) projectId);
            if (projectConfig == null) {
                Map<String, Object> errorResponse = new HashMap<>();
                errorResponse.put("success", false);
                errorResponse.put("message", "自动化审计失败: 项目配置不存在，请先完成项目配置");
                log.warn("Auto audit aborted: project config missing, projectId={}", projectId);
                return ResponseEntity.badRequest().body(errorResponse);
            }

            String resolvedEngine = resolveConfiguredEngine(projectConfig);
            projectService.updateProjectAuditCompleted((long) projectId, false);

            AuditTaskDTO taskDto = scanPipelineService.createAutoAuditTask(projectId);

            if (async && !wait) {
                Map<String, Object> response = new HashMap<>();
                response.put("success", true);
                response.put("message", "自动化审计任务已创建");
                response.put("taskId", taskDto.getId());
                response.put("status", taskDto.getStatus());
                response.put("engine", resolvedEngine);
                response.put("deprecated", true);
                response.put("deprecation", "请改用 POST /api/scan-tasks");
                return ResponseEntity.accepted()
                        .header("Deprecation", "true")
                        .header("Link", "</api/scan-tasks>; rel=\"successor-version\"")
                        .body(response);
            }

            AuditTaskDTO finished = scanTaskWaitService.waitForCompletion(taskDto.getId());
            AuditTask.TaskStatus terminalStatus = AuditTask.TaskStatus.valueOf(finished.getStatus());
            if (terminalStatus == AuditTask.TaskStatus.failed
                    || terminalStatus == AuditTask.TaskStatus.timeout
                    || terminalStatus == AuditTask.TaskStatus.cancelled) {
                Map<String, Object> errorResponse = new HashMap<>();
                errorResponse.put("success", false);
                errorResponse.put("message", "自动化审计失败: "
                        + (finished.getErrorMessage() != null ? finished.getErrorMessage() : finished.getStatus()));
                errorResponse.put("taskId", finished.getId());
                errorResponse.put("engine", resolvedEngine);
                return ResponseEntity.status(500).body(errorResponse);
            }

            Map<Long, List<Map<String, Object>>> result = scanTaskWaitService.extractEngineResult(finished);
            log.info("Auto audit completed via pipeline: projectId={}, taskId={}, engine={}",
                    projectId, finished.getId(), resolvedEngine);

            Map<String, Object> response = new HashMap<>();
            response.put("success", true);
            response.put("message", "自动化审计已完成");
            response.put("result", result);
            response.put("engine", resolvedEngine);
            response.put("taskId", finished.getId());
            response.put("deprecated", true);
            response.put("deprecation", "请改用 POST /api/scan-tasks");
            return ResponseEntity.ok()
                    .header("Deprecation", "true")
                    .header("Link", "</api/scan-tasks>; rel=\"successor-version\"")
                    .body(response);
        } catch (Exception e) {
            CodeQlFailureClassifier.FailureDiagnosis diagnosis = CodeQlFailureClassifier.diagnose(e);
            log.error(
                    "Auto audit failed. projectId={}, diagnosisCode={}, diagnosisSummary={}, matchedSignal={}, suggestion={}, error={}",
                    projectId,
                    diagnosis.getCode().name(),
                    diagnosis.getSummary(),
                    diagnosis.getMatchedSignal(),
                    diagnosis.getSuggestion(),
                    e.getMessage(),
                    e
            );
            Map<String, Object> errorResponse = new HashMap<>();
            errorResponse.put("success", false);
            errorResponse.put("message", "自动化审计失败: " + e.getMessage());
            errorResponse.put("diagnosisCode", diagnosis.getCode().name());
            return ResponseEntity.status(500).body(errorResponse);
        }
    }

    private String resolveConfiguredEngine(ProjectConfigDTO projectConfig) {
        String rawEngine = projectConfig.getEngine();
        String resolvedEngine = rawEngine != null ? rawEngine.trim() : "";
        if (resolvedEngine.isEmpty()) {
            resolvedEngine = ENGINE_BUILTIN;
            log.warn("Project engine is blank, fallback to builtin engine. projectId={}", projectConfig.getProjectId());
        }
        return resolvedEngine;
    }

    /**
     * 查询 CodeQL 自动化审计进度（轮询）。
     */
    /**
     * 查询 CodeQL 自动化审计进度（legacy 桥接）。
     *
     * @deprecated 请使用 {@code GET /api/audit-tasks/{taskId}/progress}
     */
    @Deprecated
    @GetMapping("/codeql-progress")
    public ResponseEntity<Map<String, Object>> getCodeQlProgress(@RequestParam Long projectId) {
        Map<String, Object> response = new HashMap<>();
        if (projectId == null) {
            response.put("success", false);
            response.put("message", "projectId 不能为空");
            return ResponseEntity.badRequest().body(response);
        }
        Map<String, Object> body = scanTaskProgressBridge.buildCodeQlProgressResponse(projectId);
        body.put("deprecated", true);
        body.put("deprecation", "请改用 GET /api/audit-tasks/{taskId}/progress");
        return ResponseEntity.ok()
                .header("Deprecation", "true")
                .header("Link", "</api/audit-tasks/{id}/progress>; rel=\"successor-version\"")
                .body(body);
    }

    /**
     * 获取所有SAST规则
     * @return SAST规则列表
     */
    @GetMapping
    public ResponseEntity<List<?>> getSastRules() {
        try {
            // 获取所有SAST规则
            List<?> rules = sastRuleService.getAllRules();
            return ResponseEntity.ok(rules);
        } catch (Exception e) {
            // 构建错误响应
            return ResponseEntity.status(500).body(new ArrayList<>());
        }
    }

    /**
     * 创建SAST规则
     * @param rule SAST规则对象
     * @return 创建的SAST规则
     */
    @PostMapping
    public ResponseEntity<Map<String, Object>> createSastRule(@RequestBody SastRule rule) {
        try {
            // 创建SAST规则
            SastRule createdRule = sastRuleService.createRule(rule);
            
            // 构建响应
            Map<String, Object> response = new HashMap<>();
            response.put("success", true);
            response.put("message", "规则创建成功");
            response.put("data", createdRule);
            return ResponseEntity.ok(response);
        } catch (Exception e) {
            // 构建错误响应
            Map<String, Object> errorResponse = new HashMap<>();
            errorResponse.put("success", false);
            errorResponse.put("message", "规则创建失败: " + e.getMessage());
            
            return ResponseEntity.status(500).body(errorResponse);
        }
    }

    /**
     * 更新SAST规则
     * @param id 规则ID
     * @param rule SAST规则对象
     * @return 更新后的SAST规则
     */
    @PutMapping("/{id}")
    public ResponseEntity<Map<String, Object>> updateSastRule(@PathVariable Long id, @RequestBody SastRule rule) {
        try {
            // 更新SAST规则
            SastRule updatedRule = sastRuleService.updateRule(id, rule);
            
            // 构建响应
            Map<String, Object> response = new HashMap<>();
            response.put("success", true);
            response.put("message", "规则更新成功");
            response.put("data", updatedRule);
            
            return ResponseEntity.ok(response);
        } catch (Exception e) {
            // 构建错误响应
            Map<String, Object> errorResponse = new HashMap<>();
            errorResponse.put("success", false);
            errorResponse.put("message", "规则更新失败: " + e.getMessage());
            
            return ResponseEntity.status(500).body(errorResponse);
        }
    }

    /**
     * 删除SAST规则
     * @param id 规则ID
     * @return 删除结果
     */
    @DeleteMapping("/{id}")
    public ResponseEntity<Map<String, Object>> deleteSastRule(@PathVariable Long id) {
        try {
            // 删除SAST规则
            sastRuleService.deleteRule(id);
            
            // 构建响应
            Map<String, Object> response = new HashMap<>();
            response.put("success", true);
            response.put("message", "规则删除成功");
            
            return ResponseEntity.ok(response);
        } catch (Exception e) {
            // 构建错误响应
            Map<String, Object> errorResponse = new HashMap<>();
            errorResponse.put("success", false);
            errorResponse.put("message", "规则删除失败: " + e.getMessage());
            
            return ResponseEntity.status(500).body(errorResponse);
        }
    }

    /**
     * 切换规则状态
     * @param id 规则ID
     * @param enabled 是否启用
     * @return 切换结果
     */
    @PutMapping("/{id}/status")
    public ResponseEntity<Map<String, Object>> toggleRuleStatus(@PathVariable Long id, @RequestBody Map<String, Boolean> request) {
        try {
            // 获取启用状态
            Boolean enabled = request.get("enabled");
            if (enabled == null) {
                Map<String, Object> errorResponse = new HashMap<>();
                errorResponse.put("success", false);
                errorResponse.put("message", "缺少enabled参数");
                return ResponseEntity.badRequest().body(errorResponse);
            }
            
            // 切换规则状态
            SastRule updatedRule = sastRuleService.toggleRuleStatus(id, enabled);
            
            // 构建响应
            Map<String, Object> response = new HashMap<>();
            response.put("success", true);
            response.put("message", enabled ? "规则已启用" : "规则已禁用");
            response.put("data", updatedRule);
            
            return ResponseEntity.ok(response);
        } catch (Exception e) {
            // 构建错误响应
            Map<String, Object> errorResponse = new HashMap<>();
            errorResponse.put("success", false);
            errorResponse.put("message", "状态更新失败: " + e.getMessage());
            
            return ResponseEntity.status(500).body(errorResponse);
        }
    }

    /**
     * 初始化默认SAST规则
     * @return 初始化结果
     */
    @PostMapping("/initialize")
    public ResponseEntity<Map<String, Boolean>> initializeDefaultRules() {
        try {
            // 初始化默认SAST规则
            boolean success = sastRuleService.initializeDefaultRules();
            Map<String, Boolean> response = new HashMap<>();
            response.put("success", success);
            return ResponseEntity.ok(response);
        } catch (Exception e) {
            // 构建错误响应
            Map<String, Boolean> response = new HashMap<>();
            response.put("success", false);
            return ResponseEntity.status(500).body(response);
        }
    }

    /**
     * 导出SAST规则
     * @return 导出的规则数据
     */
    @GetMapping("/export")
    public ResponseEntity<Map<String, Object>> exportRules() {
        try {
            List<SastRule> rules = sastRuleService.getAllRules();
            Map<String, Object> response = new HashMap<>();
            response.put("success", true);
            response.put("version", "1.0");
            response.put("total", rules.size());
            response.put("rules", rules);
            return ResponseEntity.ok(response);
        } catch (Exception e) {
            Map<String, Object> errorResponse = new HashMap<>();
            errorResponse.put("success", false);
            errorResponse.put("message", "导出规则失败: " + e.getMessage());
            return ResponseEntity.status(500).body(errorResponse);
        }
    }

    /**
     * 导入SAST规则
     * 支持两种 JSON 格式：
     * 1) { "rules": [ ... ] }
     * 2) [ ... ]
     * mode:
     * - overwrite: 存在同名规则时覆盖更新（默认）
     * - add: 仅新增，不覆盖同名规则
     */
    @PostMapping("/import")
    public ResponseEntity<Map<String, Object>> importRules(@RequestParam("file") MultipartFile file,
                                                           @RequestParam(value = "mode", required = false) String mode) {
        Map<String, Object> response = new HashMap<>();
        if (file == null || file.isEmpty()) {
            response.put("success", false);
            response.put("message", "导入文件不能为空");
            return ResponseEntity.badRequest().body(response);
        }
        String importMode = normalizeMode(mode);

        try {
            JsonNode root = objectMapper.readTree(file.getInputStream());
            JsonNode rulesNode = root;
            if (root != null && root.isObject() && root.has("rules")) {
                rulesNode = root.get("rules");
            }
            if (rulesNode == null || !rulesNode.isArray()) {
                response.put("success", false);
                response.put("message", "文件格式错误：应为规则数组或包含 rules 字段");
                return ResponseEntity.badRequest().body(response);
            }

            int createdCount = 0;
            int updatedCount = 0;
            int skippedCount = 0;
            List<String> errors = new ArrayList<>();

            for (JsonNode item : rulesNode) {
                String ruleName = text(item, "ruleName");
                String ruleType = text(item, "ruleType");
                String severity = text(item, "severity");
                String pattern = text(item, "pattern");
                if (isBlank(ruleName) || isBlank(ruleType) || isBlank(severity) || isBlank(pattern)) {
                    skippedCount++;
                    errors.add("跳过一条记录：缺少必填字段(ruleName/ruleType/severity/pattern)");
                    continue;
                }

                SastRule incoming = new SastRule();
                incoming.setRuleName(ruleName.trim());
                incoming.setRuleType(ruleType.trim());
                incoming.setSeverity(severity.trim());
                incoming.setPattern(pattern.trim());
                incoming.setRuleDescription(text(item, "ruleDescription"));
                incoming.setEnabled(bool(item, "enabled", true));

                try {
                    SastRule existing = sastRuleService.getRuleByRuleName(incoming.getRuleName());
                    if (existing == null) {
                        sastRuleService.createRule(incoming);
                        createdCount++;
                    } else {
                        if ("add".equals(importMode)) {
                            skippedCount++;
                        } else {
                            sastRuleService.updateRule(existing.getId(), incoming);
                            updatedCount++;
                        }
                    }
                } catch (Exception ex) {
                    skippedCount++;
                    errors.add("规则[" + incoming.getRuleName() + "] 导入失败: " + ex.getMessage());
                }
            }

            response.put("success", true);
            response.put("message", "导入完成");
            response.put("mode", importMode);
            response.put("created", createdCount);
            response.put("updated", updatedCount);
            response.put("skipped", skippedCount);
            response.put("errors", errors);
            return ResponseEntity.ok(response);
        } catch (IOException e) {
            response.put("success", false);
            response.put("message", "读取导入文件失败: " + e.getMessage());
            return ResponseEntity.badRequest().body(response);
        } catch (Exception e) {
            response.put("success", false);
            response.put("message", "导入规则失败: " + e.getMessage());
            return ResponseEntity.status(500).body(response);
        }
    }

    private String text(JsonNode node, String field) {
        if (node == null || !node.has(field) || node.get(field).isNull()) {
            return null;
        }
        return node.get(field).asText();
    }

    private boolean bool(JsonNode node, String field, boolean defaultValue) {
        if (node == null || !node.has(field) || node.get(field).isNull()) {
            return defaultValue;
        }
        return node.get(field).asBoolean(defaultValue);
    }

    private boolean isBlank(String value) {
        return value == null || value.trim().isEmpty();
    }

    private String normalizeMode(String mode) {
        if (mode == null) {
            return "overwrite";
        }
        String normalized = mode.trim().toLowerCase();
        if ("add".equals(normalized) || "overwrite".equals(normalized)) {
            return normalized;
        }
        return "overwrite";
    }

    /**
     * 初始化默认漏洞类型
     * @return 初始化结果
     */
    @PostMapping("/types/initialize")
    public ResponseEntity<Map<String, Object>> initializeDefaultTypes() {
        try {
            // 初始化默认漏洞类型
            boolean success = vulnerabilityTypeService.initializeDefaultTypes();
            
            // 构建响应
            Map<String, Object> response = new HashMap<>();
            response.put("success", success);
            response.put("message", success ? "默认漏洞类型初始化成功" : "默认漏洞类型初始化失败");
            
            return ResponseEntity.ok(response);
        } catch (Exception e) {
            // 构建错误响应
            Map<String, Object> errorResponse = new HashMap<>();
            errorResponse.put("success", false);
            errorResponse.put("message", "默认漏洞类型初始化失败: " + e.getMessage());
            
            return ResponseEntity.status(500).body(errorResponse);
        }
    }

    /**
     * 获取所有漏洞类型
     * @return 漏洞类型列表
     */
    @GetMapping("/types")
    public ResponseEntity<Map<String, Object>> getAllVulnerabilityTypes() {
        try {
            // 获取所有漏洞类型
            List<VulnerabilityType> types = vulnerabilityTypeService.getAllTypes();
            
            // 构建响应
            Map<String, Object> response = new HashMap<>();
            response.put("success", true);
            response.put("data", types);
            
            return ResponseEntity.ok(response);
        } catch (Exception e) {
            // 构建错误响应
            Map<String, Object> errorResponse = new HashMap<>();
            errorResponse.put("success", false);
            errorResponse.put("message", "获取漏洞类型失败: " + e.getMessage());
            
            return ResponseEntity.status(500).body(errorResponse);
        }
    }

    /**
     * 根据ID获取漏洞类型
     * @param id 漏洞类型ID
     * @return 漏洞类型
     */
    @GetMapping("/types/{id}")
    public ResponseEntity<Map<String, Object>> getVulnerabilityTypeById(@PathVariable Long id) {
        try {
            // 获取漏洞类型
            VulnerabilityType type = vulnerabilityTypeService.getTypeById(id);
            
            // 构建响应
            Map<String, Object> response = new HashMap<>();
            response.put("success", true);
            response.put("data", type);
            
            return ResponseEntity.ok(response);
        } catch (Exception e) {
            // 构建错误响应
            Map<String, Object> errorResponse = new HashMap<>();
            errorResponse.put("success", false);
            errorResponse.put("message", "获取漏洞类型失败: " + e.getMessage());
            
            return ResponseEntity.status(500).body(errorResponse);
        }
    }

    /**
     * 创建漏洞类型
     * @param type 漏洞类型
     * @return 创建的漏洞类型
     */
    @PostMapping("/types")
    public ResponseEntity<Map<String, Object>> createVulnerabilityType(@RequestBody VulnerabilityType type) {
        try {
            // 创建漏洞类型
            VulnerabilityType createdType = vulnerabilityTypeService.createType(type);
            
            // 构建响应
            Map<String, Object> response = new HashMap<>();
            response.put("success", true);
            response.put("message", "漏洞类型创建成功");
            response.put("data", createdType);
            
            return ResponseEntity.ok(response);
        } catch (Exception e) {
            // 构建错误响应
            Map<String, Object> errorResponse = new HashMap<>();
            errorResponse.put("success", false);
            errorResponse.put("message", "漏洞类型创建失败: " + e.getMessage());
            
            return ResponseEntity.status(500).body(errorResponse);
        }
    }

    /**
     * 更新漏洞类型
     * @param id 漏洞类型ID
     * @param type 漏洞类型
     * @return 更新后的漏洞类型
     */
    @PutMapping("/types/{id}")
    public ResponseEntity<Map<String, Object>> updateVulnerabilityType(@PathVariable Long id, @RequestBody VulnerabilityType type) {
        try {
            // 更新漏洞类型
            VulnerabilityType updatedType = vulnerabilityTypeService.updateType(id, type);
            
            // 构建响应
            Map<String, Object> response = new HashMap<>();
            response.put("success", true);
            response.put("message", "漏洞类型更新成功");
            response.put("data", updatedType);
            
            return ResponseEntity.ok(response);
        } catch (Exception e) {
            // 构建错误响应
            Map<String, Object> errorResponse = new HashMap<>();
            errorResponse.put("success", false);
            errorResponse.put("message", "漏洞类型更新失败: " + e.getMessage());
            
            return ResponseEntity.status(500).body(errorResponse);
        }
    }

    /**
     * 删除漏洞类型
     * @param id 漏洞类型ID
     * @return 删除结果
     */
    @DeleteMapping("/types/{id}")
    public ResponseEntity<Map<String, Object>> deleteVulnerabilityType(@PathVariable Long id) {
        try {
            // 删除漏洞类型
            vulnerabilityTypeService.deleteType(id);
            
            // 构建响应
            Map<String, Object> response = new HashMap<>();
            response.put("success", true);
            response.put("message", "漏洞类型删除成功");
            
            return ResponseEntity.ok(response);
        } catch (Exception e) {
            // 构建错误响应
            Map<String, Object> errorResponse = new HashMap<>();
            errorResponse.put("success", false);
            errorResponse.put("message", "漏洞类型删除失败: " + e.getMessage());
            
            return ResponseEntity.status(500).body(errorResponse);
        }
    }

    /**
     * 切换漏洞类型状态
     * @param id 漏洞类型ID
     * @param enabled 是否启用
     * @return 切换结果
     */
    @PutMapping("/types/{id}/status")
    public ResponseEntity<Map<String, Object>> toggleVulnerabilityTypeStatus(@PathVariable Long id, @RequestBody Map<String, Boolean> request) {
        try {
            // 获取启用状态
            Boolean enabled = request.get("enabled");
            if (enabled == null) {
                Map<String, Object> errorResponse = new HashMap<>();
                errorResponse.put("success", false);
                errorResponse.put("message", "缺少enabled参数");
                return ResponseEntity.badRequest().body(errorResponse);
            }
            
            // 切换漏洞类型状态
            VulnerabilityType updatedType = vulnerabilityTypeService.toggleTypeStatus(id, enabled);
            
            // 构建响应
            Map<String, Object> response = new HashMap<>();
            response.put("success", true);
            response.put("message", enabled ? "漏洞类型已启用" : "漏洞类型已禁用");
            response.put("data", updatedType);
            
            return ResponseEntity.ok(response);
        } catch (Exception e) {
            // 构建错误响应
            Map<String, Object> errorResponse = new HashMap<>();
            errorResponse.put("success", false);
            errorResponse.put("message", "状态更新失败: " + e.getMessage());
            
            return ResponseEntity.status(500).body(errorResponse);
        }
    }
}
