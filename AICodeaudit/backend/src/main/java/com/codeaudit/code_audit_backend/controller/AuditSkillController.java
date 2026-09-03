package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.audit.ai.skill.AuditSkillRegistry;
import com.codeaudit.code_audit_backend.audit.ai.skill.ProjectSkillConfigService;
import com.codeaudit.code_audit_backend.audit.ai.skill.ResolvedSkill;
import com.codeaudit.code_audit_backend.audit.ai.skill.SkillManifest;
import com.codeaudit.code_audit_backend.audit.ai.skill.SkillPackageService;
import com.codeaudit.code_audit_backend.audit.ai.skill.SkillPromptComposer;
import com.codeaudit.code_audit_backend.audit.ai.skill.SkillResolutionInput;
import com.codeaudit.code_audit_backend.audit.ai.skill.SkillScriptDecl;
import com.codeaudit.code_audit_backend.audit.ai.skill.SkillScriptOutcome;
import com.codeaudit.code_audit_backend.audit.ai.skill.SkillScriptRunner;
import com.codeaudit.code_audit_backend.audit.ai.skill.SkillToolDecl;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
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
 * 审计技能管理 API：技能清单查询 + 项目级开关覆盖 + ZIP 技能包导入/卸载 + 脚本试运行。
 * 走默认 JWT 认证（与 /api/ai-audit/* 其余管理接口一致）。
 * 信任边界：技能包脚本等同服务端代码，仅管理员可导入，务必只导入可信来源的 ZIP。
 */
@RestController
@RequestMapping("/api/ai-audit/skills")
@RequiredArgsConstructor
@Slf4j
public class AuditSkillController {

    private final AuditSkillRegistry auditSkillRegistry;
    private final ProjectSkillConfigService projectSkillConfigService;
    private final SkillPromptComposer skillPromptComposer;
    private final SkillPackageService skillPackageService;
    private final SkillScriptRunner skillScriptRunner;

    /**
     * 全部内置技能清单；带解析上下文参数时附带 resolve 结果（命中/覆盖状态）。
     */
    @GetMapping
    public ResponseEntity<Map<String, Object>> listSkills(
            @RequestParam(required = false) Long projectId,
            @RequestParam(required = false) String language,
            @RequestParam(required = false) String defectType,
            @RequestParam(required = false) String engineCode) {
        Map<String, Boolean> overrides = projectSkillConfigService.resolveOverrides(projectId);
        Set<String> resolvedIds = new HashSet<>();
        if (projectId != null && projectId > 0) {
            SkillResolutionInput input = new SkillResolutionInput();
            input.setProjectId(projectId);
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
            item.put("projectOverride", override != null);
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
     *
     * @param force 同 id 已存在导入包时覆盖
     */
    @PostMapping("/import")
    public ResponseEntity<Map<String, Object>> importSkillPackage(
            @RequestParam("file") MultipartFile file,
            @RequestParam(required = false, defaultValue = "false") boolean force) {
        Map<String, Object> resp = new LinkedHashMap<>();
        try {
            SkillManifest manifest = skillPackageService.importZip(file, force);
            auditSkillRegistry.reloadImported();
            log.info("技能包导入并热加载完成 id={} version={}", manifest.getId(), manifest.getVersion());
            resp.put("success", true);
            resp.put("message", "技能包导入成功: " + manifest.getId());
            resp.put("skill", manifestView(manifest));
            return ResponseEntity.ok(resp);
        } catch (IllegalArgumentException e) {
            resp.put("success", false);
            resp.put("message", e.getMessage());
            return ResponseEntity.badRequest().body(resp);
        } catch (Exception e) {
            log.warn("技能包导入失败 file={}: {}", file != null ? file.getOriginalFilename() : null, e.getMessage());
            resp.put("success", false);
            resp.put("message", "技能包导入失败: " + e.getMessage());
            return ResponseEntity.internalServerError().body(resp);
        }
    }

    /**
     * 卸载导入的技能包（内置技能不可卸载）。
     */
    @DeleteMapping("/{skillId}/import")
    public ResponseEntity<Map<String, Object>> uninstallSkillPackage(@PathVariable String skillId) {
        Map<String, Object> resp = new LinkedHashMap<>();
        try {
            boolean removed = skillPackageService.uninstall(skillId);
            if (!removed) {
                resp.put("success", false);
                resp.put("message", "技能不存在或为内置技能（内置技能不可卸载）: " + skillId);
                return ResponseEntity.badRequest().body(resp);
            }
            auditSkillRegistry.reloadImported();
            resp.put("success", true);
            resp.put("message", "技能包已卸载: " + skillId);
            return ResponseEntity.ok(resp);
        } catch (Exception e) {
            resp.put("success", false);
            resp.put("message", "技能包卸载失败: " + e.getMessage());
            return ResponseEntity.internalServerError().body(resp);
        }
    }

    /**
     * 脚本试运行：以请求体 JSON 作为 stdin 上下文执行技能包内脚本，返回 stdout 解析结果。
     * pre_audit 钩子脚本亦可用本接口单独验证。
     */
    @PostMapping("/{skillId}/scripts/{scriptName}/run")
    public ResponseEntity<Map<String, Object>> runSkillScript(
            @PathVariable String skillId,
            @PathVariable String scriptName,
            @RequestBody(required = false) Map<String, Object> input) {
        Map<String, Object> resp = new LinkedHashMap<>();
        SkillManifest manifest = auditSkillRegistry.byId(skillId);
        if (manifest == null) {
            resp.put("success", false);
            resp.put("message", "技能不存在: " + skillId);
            return ResponseEntity.badRequest().body(resp);
        }
        SkillScriptDecl script = manifest.scriptByName(scriptName);
        if (script == null) {
            resp.put("success", false);
            resp.put("message", "技能 " + skillId + " 不存在脚本: " + scriptName);
            return ResponseEntity.badRequest().body(resp);
        }
        SkillScriptOutcome outcome = skillScriptRunner.run(manifest, script, input);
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
            resp.put("success", false);
            resp.put("message", "技能不存在: " + skillId);
            return ResponseEntity.badRequest().body(resp);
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
            @RequestParam(required = false) Long projectId,
            @RequestParam(required = false) String language,
            @RequestParam(required = false) String defectType,
            @RequestParam(required = false) String engineCode) {
        SkillResolutionInput input = new SkillResolutionInput();
        input.setProjectId(projectId);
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
     * 批量设置项目级技能开关；enabled 传 null 表示批量还原为默认开关。
     */
    @PutMapping("/configs/batch")
    public ResponseEntity<Map<String, Object>> updateConfigsBatch(
            @RequestBody SkillConfigBatchRequest body) {
        Map<String, Object> resp = new LinkedHashMap<>();
        if (body == null || body.getProjectId() == null || body.getProjectId() <= 0) {
            resp.put("success", false);
            resp.put("message", "projectId 不能为空");
            return ResponseEntity.badRequest().body(resp);
        }
        if (body.getSkillIds() == null || body.getSkillIds().isEmpty()) {
            resp.put("success", false);
            resp.put("message", "skillIds 不能为空");
            return ResponseEntity.badRequest().body(resp);
        }
        List<String> unknown = new ArrayList<>();
        for (String skillId : body.getSkillIds()) {
            if (!auditSkillRegistry.exists(skillId)) {
                unknown.add(skillId);
            }
        }
        if (!unknown.isEmpty()) {
            resp.put("success", false);
            resp.put("message", "技能不存在: " + String.join(", ", unknown));
            return ResponseEntity.badRequest().body(resp);
        }
        int updated = 0;
        for (String skillId : body.getSkillIds()) {
            projectSkillConfigService.setEnabled(body.getProjectId(), skillId, body.getEnabled());
            updated++;
        }
        resp.put("success", true);
        resp.put("projectId", body.getProjectId());
        resp.put("updated", updated);
        resp.put("enabled", body.getEnabled());
        resp.put("message", body.getEnabled() == null
                ? "已批量还原 " + updated + " 个技能为默认开关"
                : "已批量" + (body.getEnabled() ? "启用" : "停用") + " " + updated + " 个技能");
        return ResponseEntity.ok(resp);
    }

    /**
     * 设置项目级技能开关；enabled 传 null 表示还原为默认开关。
     */
    @PutMapping("/{skillId}/config")
    public ResponseEntity<Map<String, Object>> updateConfig(
            @PathVariable String skillId,
            @RequestBody SkillConfigRequest body) {
        Map<String, Object> resp = new LinkedHashMap<>();
        if (body == null || body.getProjectId() == null || body.getProjectId() <= 0) {
            resp.put("success", false);
            resp.put("message", "projectId 不能为空");
            return ResponseEntity.badRequest().body(resp);
        }
        if (!auditSkillRegistry.exists(skillId)) {
            resp.put("success", false);
            resp.put("message", "技能不存在: " + skillId);
            return ResponseEntity.badRequest().body(resp);
        }
        try {
            projectSkillConfigService.setEnabled(body.getProjectId(), skillId, body.getEnabled());
            resp.put("success", true);
            resp.put("skillId", skillId);
            resp.put("projectId", body.getProjectId());
            resp.put("enabled", body.getEnabled());
            resp.put("message", body.getEnabled() == null ? "已还原默认开关" : "已更新项目开关");
            return ResponseEntity.ok(resp);
        } catch (IllegalArgumentException e) {
            resp.put("success", false);
            resp.put("message", e.getMessage());
            return ResponseEntity.badRequest().body(resp);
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
        if (imported) {
            SkillPackageService.ImportMeta meta = skillPackageService.readMeta(manifest.getId());
            if (meta != null) {
                Map<String, Object> metaView = new LinkedHashMap<>();
                metaView.put("importedAt", meta.getImportedAt());
                metaView.put("zipSha256", meta.getZipSha256());
                metaView.put("fileCount", meta.getFileCount());
                metaView.put("originalFilename", meta.getOriginalFilename());
                item.put("importedMeta", metaView);
            }
        }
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

    public static class SkillConfigRequest {
        private Long projectId;
        /** true/false 覆盖开关；null 还原默认 */
        private Boolean enabled;

        public Long getProjectId() {
            return projectId;
        }

        public void setProjectId(Long projectId) {
            this.projectId = projectId;
        }

        public Boolean getEnabled() {
            return enabled;
        }

        public void setEnabled(Boolean enabled) {
            this.enabled = enabled;
        }
    }

    public static class SkillConfigBatchRequest {
        private Long projectId;
        private List<String> skillIds;
        /** true/false 批量覆盖开关；null 批量还原默认 */
        private Boolean enabled;

        public Long getProjectId() {
            return projectId;
        }

        public void setProjectId(Long projectId) {
            this.projectId = projectId;
        }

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
