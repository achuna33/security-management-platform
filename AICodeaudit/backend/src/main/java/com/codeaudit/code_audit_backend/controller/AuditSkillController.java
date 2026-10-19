package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;

import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogEventType;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogRecord;
import com.codeaudit.code_audit_backend.audit.ai.skill.AuditSkillRegistry;
import com.codeaudit.code_audit_backend.audit.ai.skill.ResolvedSkill;
import com.codeaudit.code_audit_backend.audit.ai.skill.SkillGlobalConfigService;
import com.codeaudit.code_audit_backend.audit.ai.skill.SkillManifest;
import com.codeaudit.code_audit_backend.audit.ai.skill.SkillPackageService;
import com.codeaudit.code_audit_backend.audit.ai.skill.SkillPromptComposer;
import com.codeaudit.code_audit_backend.audit.ai.skill.SkillResolutionInput;
import com.codeaudit.code_audit_backend.audit.ai.skill.SkillScriptDecl;
import com.codeaudit.code_audit_backend.audit.ai.skill.SkillScriptOutcome;
import com.codeaudit.code_audit_backend.audit.ai.skill.SkillScriptRunner;
import com.codeaudit.code_audit_backend.audit.ai.skill.SkillTier;
import com.codeaudit.code_audit_backend.audit.ai.skill.SkillToolDecl;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import com.codeaudit.code_audit_backend.utils.LogUtils;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 审计技能管理 API：技能清单查询 + 平台级开关覆盖 + ZIP 技能包导入/卸载 + 脚本试运行 + 人工审核。
 * 开关全项目统一生效；技能适用范围由清单触发条件（语言/漏洞类型/引擎）自动匹配。
 * 审核闸门：导入包一律以待审核落地（无论清单 enabledByDefault 声明），管理员确认放行（确认即启用）后才参与审计解析。
 * 走默认 JWT 认证（与 /api/ai-audit/* 其余管理接口一致）。
 * 信任边界：技能包脚本等同服务端代码，仅管理员可导入，务必只导入可信来源的 ZIP。
 */
@RestController
@RequestMapping("/api/ai-audit/skills")
@RequiredArgsConstructor
@Slf4j
public class AuditSkillController {

    private final AuditSkillRegistry auditSkillRegistry;
    private final SkillGlobalConfigService skillGlobalConfigService;
    private final SkillPromptComposer skillPromptComposer;
    private final SkillPackageService skillPackageService;
    private final SkillScriptRunner skillScriptRunner;
    private final AiAuditLogService aiAuditLogService;

    /**
     * 全部内置技能清单；带解析上下文参数（语言/漏洞类型/引擎任一）时附带 resolve 结果（命中状态）。
     */
    @GetMapping
    public ResponseEntity<Map<String, Object>> listSkills(
            @RequestParam(required = false) String language,
            @RequestParam(required = false) String defectType,
            @RequestParam(required = false) String engineCode) {
        Map<String, Boolean> overrides = skillGlobalConfigService.resolveOverrides();
        Set<String> resolvedIds = new HashSet<>();
        if (StringUtils.hasText(language) || StringUtils.hasText(defectType)
                || StringUtils.hasText(engineCode)) {
            SkillResolutionInput input = new SkillResolutionInput();
            input.setLanguage(language);
            input.setDefectType(defectType);
            input.setEngineCode(engineCode);
            for (ResolvedSkill skill : auditSkillRegistry.resolve(input)) {
                resolvedIds.add(skill.getId());
            }
        }
        List<Map<String, Object>> skills = new ArrayList<>();
        for (SkillManifest manifest : auditSkillRegistry.all()) {
            Map<String, Object> item = manifestView(manifest);
            Boolean override = overrides.get(manifest.getId());
            item.put("globalOverride", override != null);
            item.put("effectiveEnabled", override != null ? override : manifest.isEnabledByDefault());
            item.put("resolved", resolvedIds.contains(manifest.getId()));
            skills.add(item);
        }
        Map<String, Object> resp = new LinkedHashMap<>();
        resp.put("success", true);
        resp.put("count", skills.size());
        resp.put("skills", skills);
        Map<String, Object> scriptRuntime = new LinkedHashMap<>();
        scriptRuntime.put("enabled", skillScriptRunner.isExecutionEnabled());
        scriptRuntime.put("pythonCommand", skillScriptRunner.pythonCommand());
        scriptRuntime.put("defaultTimeoutSeconds", skillScriptRunner.defaultTimeoutSeconds());
        scriptRuntime.put("maxTimeoutSeconds", skillScriptRunner.maxTimeoutSeconds());
        resp.put("scriptRuntime", scriptRuntime);
        return ResponseEntity.ok(resp);
    }

    /**
     * 导入 ZIP 技能包（根或唯一一级子目录需含 skill.yml，可选 scripts/）。
     * 技能包脚本等同服务端代码，导入/审核/试运行仅限管理员。
     *
     * @param force 同 id 已存在导入包时覆盖
     */
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    @PostMapping("/import")
    public ResponseEntity<Map<String, Object>> importSkillPackage(
            @RequestParam("file") MultipartFile file,
            @RequestParam(required = false, defaultValue = "false") boolean force) {
        Map<String, Object> resp = new LinkedHashMap<>();
        try {
            SkillManifest manifest = skillPackageService.importZip(file, force);
            auditSkillRegistry.reloadImported();
            log.info("技能包导入并热加载完成 id={} version={}", manifest.getId(), manifest.getVersion());
            aiAuditLogService.record(AiAuditLogRecord.of(AiAuditLogEventType.SKILL_IMPORTED,
                            AiAuditLogEventType.STATUS_SUCCESS)
                    .operator(LogUtils.resolveUsername())
                    .detail("skillId", manifest.getId())
                    .detail("version", manifest.getVersion())
                    .detail("force", force));
            resp.put("success", true);
            resp.put("message", "技能包导入成功: " + manifest.getId()
                    + (auditSkillRegistry.isPendingReview(manifest.getId()) ? "（待人工确认后生效）" : ""));
            resp.put("skill", manifestView(manifest));
            return ResponseEntity.ok(resp);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, e.getMessage(), null));
        } catch (Exception e) {
            log.warn("技能包导入失败 file={}: {}", file != null ? file.getOriginalFilename() : null, e.getMessage());
            aiAuditLogService.record(AiAuditLogRecord.of(AiAuditLogEventType.SKILL_IMPORTED,
                            AiAuditLogEventType.STATUS_FAILED)
                    .operator(LogUtils.resolveUsername())
                    .detail("filename", file != null ? file.getOriginalFilename() : null)
                    .error("IMPORT_FAILED", e.getMessage()));
            return ResponseEntity.internalServerError().body(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR, "技能包导入失败: " + e.getMessage(), null));
        }
    }

    /**
     * 人工确认放行导入技能：确认即启用（同时打开平台级开关），并写审计日志。
     * 仅导入技能需要审核；内置技能随平台发布即受信。重复确认幂等成功。
     */
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    @PutMapping("/{skillId}/review")
    public ResponseEntity<Map<String, Object>> reviewSkill(@PathVariable String skillId) {
        Map<String, Object> resp = new LinkedHashMap<>();
        if (!auditSkillRegistry.exists(skillId)) {
            return ResponseEntity.badRequest().body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, "技能不存在: " + skillId, null));
        }
        if (!auditSkillRegistry.isImported(skillId)) {
            return ResponseEntity.badRequest().body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST,
                    "内置技能随平台发布即受信，无需审核: " + skillId, null));
        }
        if (!auditSkillRegistry.isPendingReview(skillId)) {
            // 幂等：已确认的重复确认不重复盖章（保留首次审核人与时间）
            resp.put("success", true);
            resp.put("skillId", skillId);
            resp.put("reviewStatus", SkillPackageService.ImportMeta.REVIEW_CONFIRMED);
            resp.put("message", "已是确认状态: " + skillId);
            return ResponseEntity.ok(resp);
        }
        try {
            String operator = LogUtils.resolveUsername();
            // 先开开关、后落确认：确认写盘失败时技能仍待审核（pending 优先于开关），不会带病生效
            skillGlobalConfigService.setEnabled(skillId, Boolean.TRUE);
            SkillPackageService.ImportMeta meta = skillPackageService.markReviewed(skillId, operator);
            auditSkillRegistry.reloadImported();
            aiAuditLogService.record(AiAuditLogRecord.of(AiAuditLogEventType.SKILL_REVIEWED,
                            AiAuditLogEventType.STATUS_SUCCESS)
                    .operator(operator)
                    .detail("skillId", skillId)
                    .detail("version", meta.getVersion())
                    .detail("zipSha256", meta.getZipSha256()));
            resp.put("success", true);
            resp.put("skillId", skillId);
            resp.put("reviewStatus", SkillPackageService.ImportMeta.REVIEW_CONFIRMED);
            resp.put("enabled", Boolean.TRUE);
            resp.put("message", "已确认并启用: " + skillId);
            return ResponseEntity.ok(resp);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, e.getMessage(), null));
        } catch (Exception e) {
            log.warn("技能确认失败 id={}: {}", skillId, e.getMessage());
            return ResponseEntity.internalServerError().body(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR, "技能确认失败: " + e.getMessage(), null));
        }
    }

    /**
     * 卸载导入的技能包（内置技能不可卸载）；同步清理其平台级开关，避免幽灵配置。
     */
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    @DeleteMapping("/{skillId}/import")
    public ResponseEntity<Map<String, Object>> uninstallSkillPackage(@PathVariable String skillId) {
        Map<String, Object> resp = new LinkedHashMap<>();
        try {
            boolean removed = skillPackageService.uninstall(skillId);
            if (!removed) {
                return ResponseEntity.badRequest().body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, "技能不存在或为内置技能（内置技能不可卸载）: " + skillId, null));
            }
            skillGlobalConfigService.deleteForSkill(skillId);
            auditSkillRegistry.reloadImported();
            aiAuditLogService.record(AiAuditLogRecord.of(AiAuditLogEventType.SKILL_UNINSTALLED,
                            AiAuditLogEventType.STATUS_SUCCESS)
                    .operator(LogUtils.resolveUsername())
                    .detail("skillId", skillId));
            resp.put("success", true);
            resp.put("message", "技能包已卸载: " + skillId);
            return ResponseEntity.ok(resp);
        } catch (Exception e) {
            aiAuditLogService.record(AiAuditLogRecord.of(AiAuditLogEventType.SKILL_UNINSTALLED,
                            AiAuditLogEventType.STATUS_FAILED)
                    .operator(LogUtils.resolveUsername())
                    .detail("skillId", skillId)
                    .error("UNINSTALL_FAILED", e.getMessage()));
            return ResponseEntity.internalServerError().body(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR, "技能包卸载失败: " + e.getMessage(), null));
        }
    }

    /**
     * 脚本试运行：以请求体 JSON 作为 stdin 上下文执行技能包内脚本，返回 stdout 解析结果。
     * pre_audit 钩子脚本亦可用本接口单独验证。脚本等同服务端代码执行，仅限管理员。
     */
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    @PostMapping("/{skillId}/scripts/{scriptName}/run")
    public ResponseEntity<Map<String, Object>> runSkillScript(
            @PathVariable String skillId,
            @PathVariable String scriptName,
            @RequestBody(required = false) Map<String, Object> input) {
        Map<String, Object> resp = new LinkedHashMap<>();
        SkillManifest manifest = auditSkillRegistry.byId(skillId);
        if (manifest == null) {
            return ResponseEntity.badRequest().body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, "技能不存在: " + skillId, null));
        }
        SkillScriptDecl script = manifest.scriptByName(scriptName);
        if (script == null) {
            return ResponseEntity.badRequest().body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, "技能 " + skillId + " 不存在脚本: " + scriptName, null));
        }
        SkillScriptOutcome outcome = skillScriptRunner.run(manifest, script, input);
        AiAuditLogRecord runLog = AiAuditLogRecord.of(AiAuditLogEventType.SKILL_SCRIPT_RUN,
                        outcome.isSuccess() ? AiAuditLogEventType.STATUS_SUCCESS : AiAuditLogEventType.STATUS_FAILED)
                .operator(LogUtils.resolveUsername())
                .durationMs(outcome.getDurationMs())
                .detail("skillId", skillId)
                .detail("script", scriptName)
                .detail("hintsCount", outcome.getHints() != null ? outcome.getHints().size() : 0)
                .detail("dataChars", outcome.getDataJson() != null ? outcome.getDataJson().length() : 0);
        if (!outcome.isSuccess()) {
            runLog.error("SKILL_SCRIPT_FAILED", joinScriptError(outcome.getMessage(), outcome.getStderrPreview()));
        }
        aiAuditLogService.record(runLog);
        resp.put("success", true);
        resp.put("skillId", skillId);
        resp.put("script", scriptName);
        resp.put("outcome", outcomeView(outcome));
        return ResponseEntity.ok(resp);
    }

    @GetMapping("/{skillId}")
    public ResponseEntity<Map<String, Object>> getSkill(@PathVariable String skillId) {
        SkillManifest manifest = auditSkillRegistry.byId(skillId);
        Map<String, Object> resp = new LinkedHashMap<>();
        if (manifest == null) {
            return ResponseEntity.badRequest().body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, "技能不存在: " + skillId, null));
        }
        resp.put("success", true);
        resp.put("skill", manifestView(manifest));
        return ResponseEntity.ok(resp);
    }

    /**
     * 注入预览（试算）：按解析上下文返回技能段原文与 skill_manifest，
     * 不落库、不触发审计。技能段当前不再注入审计 prompt，仅供管理界面核对技能内容。
     */
    @GetMapping("/preview")
    public ResponseEntity<Map<String, Object>> previewInjection(
            @RequestParam(required = false) String language,
            @RequestParam(required = false) String defectType,
            @RequestParam(required = false) String engineCode) {
        SkillResolutionInput input = new SkillResolutionInput();
        input.setLanguage(language);
        input.setDefectType(defectType);
        input.setEngineCode(engineCode);
        List<ResolvedSkill> resolved = auditSkillRegistry.resolve(input);
        String section = skillPromptComposer.compose(resolved);
        String manifestJson = skillPromptComposer.buildManifestJson(resolved);
        List<String> skillIds = new ArrayList<>();
        for (ResolvedSkill skill : resolved) {
            skillIds.add(skill.getId());
        }
        Map<String, Object> resp = new LinkedHashMap<>();
        resp.put("success", true);
        resp.put("skillIds", skillIds);
        resp.put("resolvedCount", skillIds.size());
        resp.put("section", section);
        resp.put("sectionChars", section != null ? section.length() : 0);
        resp.put("manifestJson", manifestJson);
        return ResponseEntity.ok(resp);
    }

    /**
     * 批量设置平台级技能开关；enabled 传 null 表示批量还原为清单默认开关。
     * 开关影响全部项目的审计行为，仅限管理员。
     */
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    @PutMapping("/configs/batch")
    public ResponseEntity<Map<String, Object>> updateConfigsBatch(
            @RequestBody SkillConfigBatchRequest body) {
        Map<String, Object> resp = new LinkedHashMap<>();
        if (body == null || body.getSkillIds() == null || body.getSkillIds().isEmpty()) {
            return ResponseEntity.badRequest().body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, "skillIds 不能为空", null));
        }
        List<String> unknown = new ArrayList<>();
        for (String skillId : body.getSkillIds()) {
            if (!auditSkillRegistry.exists(skillId)) {
                unknown.add(skillId);
            }
        }
        if (!unknown.isEmpty()) {
            return ResponseEntity.badRequest().body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, "技能不存在: " + String.join(", ", unknown), null));
        }
        int updated = 0;
        for (String skillId : body.getSkillIds()) {
            skillGlobalConfigService.setEnabled(skillId, body.getEnabled());
            updated++;
        }
        aiAuditLogService.record(AiAuditLogRecord.of(AiAuditLogEventType.SKILL_TOGGLED,
                        AiAuditLogEventType.STATUS_SUCCESS)
                .operator(LogUtils.resolveUsername())
                .detail("skillIds", body.getSkillIds().size() > 20
                        ? body.getSkillIds().subList(0, 20) : body.getSkillIds())
                .detail("count", updated)
                .detail("enabled", body.getEnabled()));
        resp.put("success", true);
        resp.put("updated", updated);
        resp.put("enabled", body.getEnabled());
        resp.put("message", body.getEnabled() == null
                ? "已批量还原 " + updated + " 个技能为默认开关"
                : "已批量" + (body.getEnabled() ? "启用" : "停用") + " " + updated + " 个技能");
        return ResponseEntity.ok(resp);
    }

    /**
     * 设置平台级技能开关（全项目统一生效）；enabled 传 null 表示还原为清单默认开关。
     */
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    @PutMapping("/{skillId}/config")
    public ResponseEntity<Map<String, Object>> updateConfig(
            @PathVariable String skillId,
            @RequestBody SkillConfigRequest body) {
        Map<String, Object> resp = new LinkedHashMap<>();
        if (!auditSkillRegistry.exists(skillId)) {
            return ResponseEntity.badRequest().body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, "技能不存在: " + skillId, null));
        }
        try {
            skillGlobalConfigService.setEnabled(skillId, body != null ? body.getEnabled() : null);
            aiAuditLogService.record(AiAuditLogRecord.of(AiAuditLogEventType.SKILL_TOGGLED,
                            AiAuditLogEventType.STATUS_SUCCESS)
                    .operator(LogUtils.resolveUsername())
                    .detail("skillId", skillId)
                    .detail("enabled", body != null ? body.getEnabled() : null));
            resp.put("success", true);
            resp.put("skillId", skillId);
            resp.put("enabled", body != null ? body.getEnabled() : null);
            resp.put("message", body != null && body.getEnabled() == null ? "已还原默认开关" : "已更新技能开关");
            return ResponseEntity.ok(resp);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, e.getMessage(), null));
        }
    }

    private Map<String, Object> manifestView(SkillManifest manifest) {
        Map<String, Object> item = new LinkedHashMap<>();
        boolean imported = auditSkillRegistry.isImported(manifest.getId());
        item.put("id", manifest.getId());
        item.put("name", manifest.getName());
        item.put("version", manifest.getVersion());
        item.put("tier", manifest.getTier().name());
        item.put("tierLabel", manifest.getTier().getLabel());
        item.put("description", manifest.getDescription());
        item.put("author", manifest.getAuthor());
        item.put("source", imported ? "IMPORTED" : "BUILTIN");
        item.put("enabledByDefault", manifest.isEnabledByDefault());
        item.put("order", manifest.getOrder());
        item.put("promptSection", manifest.getPromptSection() != null ? manifest.getPromptSection() : "");
        item.put("promptSectionChars",
                manifest.getPromptSection() != null ? manifest.getPromptSection().trim().length() : 0);
        // 审核状态：内置即受信；导入按元数据（缺失/历史包一律 PENDING，人工闸对所有导入生效）
        SkillPackageService.ImportMeta meta = null;
        if (imported) {
            meta = skillPackageService.readMeta(manifest.getId());
            boolean confirmed = meta != null
                    && SkillPackageService.ImportMeta.REVIEW_CONFIRMED.equals(meta.getReviewStatus());
            item.put("reviewStatus", confirmed
                    ? SkillPackageService.ImportMeta.REVIEW_CONFIRMED
                    : SkillPackageService.ImportMeta.REVIEW_PENDING);
            item.put("reviewedBy", meta != null ? meta.getReviewedBy() : null);
            item.put("reviewedAt", meta != null ? meta.getReviewedAt() : null);
            if (meta != null) {
                Map<String, Object> metaView = new LinkedHashMap<>();
                metaView.put("importedAt", meta.getImportedAt());
                metaView.put("zipSha256", meta.getZipSha256());
                metaView.put("fileCount", meta.getFileCount());
                metaView.put("originalFilename", meta.getOriginalFilename());
                item.put("importedMeta", metaView);
            }
        } else {
            item.put("reviewStatus", "BUILTIN");
        }
        // 通配警示：提示词层技能未声明任何触发条件 → 将注入所有审计，人工把关时重点核对
        boolean noDeclaredDimension = manifest.getTriggers() == null
                || (isEmptyList(manifest.getTriggers().getLanguages())
                && isEmptyList(manifest.getTriggers().getDefectTypes())
                && isEmptyList(manifest.getTriggers().getEngines()));
        item.put("wildcardWarn", manifest.getTier() == SkillTier.PROMPT && noDeclaredDimension);
        if (manifest.getTriggers() != null) {
            item.put("triggersLanguages", manifest.getTriggers().getLanguages());
            item.put("triggersDefectTypes", manifest.getTriggers().getDefectTypes());
            item.put("triggersEngines", manifest.getTriggers().getEngines());
        } else {
            item.put("triggersLanguages", new ArrayList<>());
            item.put("triggersDefectTypes", new ArrayList<>());
            item.put("triggersEngines", new ArrayList<>());
        }
        List<Map<String, Object>> tools = new ArrayList<>();
        if (manifest.hasTools()) {
            for (SkillToolDecl tool : manifest.getTools()) {
                Map<String, Object> toolView = new LinkedHashMap<>();
                toolView.put("name", tool.getName());
                toolView.put("description", tool.getDescription());
                toolView.put("endpoint", tool.getEndpoint());
                tools.add(toolView);
            }
        }
        item.put("tools", tools);
        List<Map<String, Object>> scripts = new ArrayList<>();
        if (manifest.hasScripts()) {
            for (SkillScriptDecl script : manifest.getScripts()) {
                Map<String, Object> scriptView = new LinkedHashMap<>();
                scriptView.put("name", script.getName());
                scriptView.put("entry", script.getEntry());
                scriptView.put("description", script.getDescription());
                scriptView.put("language", script.getLanguage());
                scriptView.put("timeoutSeconds", script.getTimeoutSeconds());
                scriptView.put("hook", script.getHook());
                scriptView.put("preAudit", script.isPreAuditHook());
                scripts.add(scriptView);
            }
        }
        item.put("scripts", scripts);
        return item;
    }

    private Map<String, Object> outcomeView(SkillScriptOutcome outcome) {
        Map<String, Object> view = new LinkedHashMap<>();
        view.put("status", outcome.getStatus());
        view.put("hints", outcome.getHints());
        view.put("dataJson", outcome.getDataJson());
        view.put("message", outcome.getMessage());
        view.put("exitCode", outcome.getExitCode());
        view.put("durationMs", outcome.getDurationMs());
        view.put("timedOut", outcome.isTimedOut());
        view.put("stderrPreview", outcome.getStderrPreview());
        return view;
    }

    private static boolean isEmptyList(List<?> list) {
        return list == null || list.isEmpty();
    }

    /** 脚本试运行失败日志的 reason+stderr 拼接（stderr 截断到 500 字符，整条由日志服务再截 2000） */
    private static String joinScriptError(String message, String stderrPreview) {
        String reason = message != null ? message : "";
        if (stderrPreview == null || stderrPreview.trim().isEmpty()) {
            return reason;
        }
        String stderr = stderrPreview.trim();
        if (stderr.length() > 500) {
            stderr = stderr.substring(0, 500) + "...(truncated)";
        }
        return reason.isEmpty() ? "stderr: " + stderr : reason + " | stderr: " + stderr;
    }

    public static class SkillConfigRequest {
        /** true/false 覆盖开关；null 还原默认 */
        private Boolean enabled;

        public Boolean getEnabled() {
            return enabled;
        }

        public void setEnabled(Boolean enabled) {
            this.enabled = enabled;
        }
    }

    public static class SkillConfigBatchRequest {
        private List<String> skillIds;
        /** true/false 批量覆盖开关；null 批量还原默认 */
        private Boolean enabled;

        public List<String> getSkillIds() {
            return skillIds;
        }

        public void setSkillIds(List<String> skillIds) {
            this.skillIds = skillIds;
        }

        public Boolean getEnabled() {
            return enabled;
        }

        public void setEnabled(Boolean enabled) {
            this.enabled = enabled;
        }
    }
}
