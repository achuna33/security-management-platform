package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.entity.EnvVariable;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.aiprovider.AiModelRegistryCompatService;
import com.codeaudit.code_audit_backend.service.aiprovider.AiModelRouter;
import com.codeaudit.code_audit_backend.service.aiprovider.AiProviderRegistryService;
import com.codeaudit.code_audit_backend.service.aiprovider.AiPurpose;
import com.codeaudit.code_audit_backend.service.impl.ProjectConfigServiceImpl;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 审计页模型名读写（契约不变，T3 适配）：注册表激活时读聚合/写转发为用途绑定，
 * 未激活时维持旧 env_variables 行为（回滚通道）。响应结构保持兼容
 * （AIAudit.tsx / AgentModelSetupModal / VulnerabilityAiAuditDrawer 零改动）。
 */
@RestController
@RequestMapping("/api/ai-audit/model-config")
@RequiredArgsConstructor
@Slf4j
public class ModelConfigController {

    static final String KEY_LLM_RAG = "DIFY_LLM_MODEL_RAG";
    static final String KEY_LLM_AUDIT = "DIFY_LLM_MODEL_AUDIT";
    static final String KEY_EMBED_MODEL = "DIFY_EMBEDDING_MODEL";
    static final String KEY_EMBED_PROVIDER = "DIFY_EMBEDDING_PROVIDER";

    private final EnvVariableRepository envRepo;
    private final AiModelRegistryCompatService registryCompat;
    private final AiModelRouter aiModelRouter;
    private final ProjectConfigService projectConfigService;
    private final AiProviderRegistryService registryService;

    /**
     * 模型选择读接口。带 projectId 时返回该项目的<b>生效值</b>（项目覆盖 ?? 系统绑定），
     * 供审计抽屉/知识库弹窗做默认值；不带参数行为不变（全局值）。
     */
    @GetMapping
    public ResponseEntity<Map<String, String>> getConfig(@RequestParam(required = false) Long projectId) {
        Map<String, String> cfg = registryCompat.readModelSelection();
        if (projectId != null && projectId > 0) {
            try {
                ProjectConfigDTO config = projectConfigService.getProjectConfigByProjectId(projectId);
                if (config != null) {
                    String audit = ProjectConfigServiceImpl.normalizeModelOverride(config.getAiAuditModel());
                    String rag = ProjectConfigServiceImpl.normalizeModelOverride(config.getAiRagModel());
                    String embed = ProjectConfigServiceImpl.normalizeModelOverride(config.getAiEmbeddingModel());
                    if (audit != null) {
                        cfg.put("llmModelAudit", audit);
                    }
                    if (rag != null) {
                        cfg.put("llmModelRag", rag);
                    }
                    if (embed != null) {
                        cfg.put("embeddingModel", embed);
                    }
                }
            } catch (Exception e) {
                log.warn("读取项目模型覆盖失败，返回全局值 projectId={}: {}", projectId, e.getMessage());
            }
        }
        return ResponseEntity.ok(cfg);
    }

    @PutMapping
    @Transactional
    // 2026-11-06 权限排查：本写接口落系统级模型选择（注册表激活时直写用途绑定，
    // 与 AiModelSettingsController.PUT /settings 同一能力面），此前无任何角色门禁——
    // 普通 USER 可改全局审计/RAG 模型选择。对齐邻居口径：ADMIN 起。
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<Map<String, Object>> saveConfig(@RequestBody Map<String, String> body) {
        String llmRag = body.getOrDefault("llmModelRag", "");
        String llmAudit = body.getOrDefault("llmModelAudit", "");
        String embedModel = body.getOrDefault("embeddingModel", "");
        String embedProvider = body.getOrDefault("embeddingProvider", "");

        // 写转发：注册表激活时模型选择落到用途绑定（ADR-3：不双写）
        boolean handled = registryCompat.writeModelSelection(llmAudit, llmRag, embedModel);
        if (!handled) {
            write(KEY_LLM_RAG, llmRag, "RAG生成模型");
            write(KEY_LLM_AUDIT, llmAudit, "代码审计模型");
            if (!llmAudit.trim().isEmpty()) {
                write("LLM_AUDIT_MODEL", llmAudit.trim(), "审计默认模型（共享）");
            }
            if (!llmRag.trim().isEmpty()) {
                write("LLM_RAG_MODEL", llmRag.trim(), "RAG默认模型（共享）");
            }
            write(KEY_EMBED_MODEL, embedModel, "嵌入模型名称");
            write(KEY_EMBED_PROVIDER, embedProvider, "嵌入模型提供商");
        }

        Map<String, Object> skipped = new LinkedHashMap<>();
        skipped.put("attempted", false);
        skipped.put("reason", "Dify 已拆除，模型选择写入"
                + (handled ? "模型注册表用途绑定" : "本地 env_variables"));
        Map<String, Object> ok = new LinkedHashMap<>();
        ok.put("success", true);
        ok.put("difySync", skipped);
        ok.put("dslSync", skipped);
        return ResponseEntity.ok(ok);
    }

    @GetMapping("/models")
    public ResponseEntity<List<Map<String, String>>> getAvailableModels(
            @RequestParam(defaultValue = "llm") String type) {
        return ResponseEntity.ok(configuredModels(type));
    }

    /**
     * 项目级模型覆盖的候选列表（扫描配置页数据源）：
     * 三槽位（代码审计/RAG 生成/嵌入）各自的系统当前默认模型 + 已保存模型候选。
     * 候选 = 各 LLM 用途绑定（或 RAG_EMBEDDING 绑定）上的模型名 + 旧 env 键回退；
     * 仅暴露模型名与条目名，不含 endpoint/API Key（注册表敏感信息仍限 ADMIN 页）。
     */
    @GetMapping("/model-options")
    public ResponseEntity<Map<String, Object>> getModelOptions() {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("audit", slotOptions(
                Arrays.asList(AiPurpose.AUDIT_LLM, AiPurpose.RAG_LLM),
                Arrays.asList("DIFY_LLM_MODEL_AUDIT", "LLM_AUDIT_MODEL", "DIFY_LLM_MODEL_RAG", "LLM_RAG_MODEL"),
                registryCompat.boundModelOrEnv(AiPurpose.AUDIT_LLM, "DIFY_LLM_MODEL_AUDIT")));
        result.put("rag", slotOptions(
                Arrays.asList(AiPurpose.RAG_LLM, AiPurpose.AUDIT_LLM),
                Arrays.asList("DIFY_LLM_MODEL_RAG", "LLM_RAG_MODEL", "DIFY_LLM_MODEL_AUDIT", "LLM_AUDIT_MODEL"),
                registryCompat.boundModelOrEnv(AiPurpose.RAG_LLM, "DIFY_LLM_MODEL_RAG")));
        result.put("embedding", slotOptions(
                Arrays.asList(AiPurpose.RAG_EMBEDDING),
                Arrays.asList("DIFY_EMBEDDING_MODEL"),
                registryCompat.boundModelOrEnv(AiPurpose.RAG_EMBEDDING, "DIFY_EMBEDDING_MODEL")));
        return ResponseEntity.ok(result);
    }

    /**
     * 项目级模型覆盖的实时候选（扫描配置页「获取列表」，口径对齐 AI 配置总览的用途绑定弹窗）：
     * 按槽位取该用途的系统绑定条目，用其协议/Endpoint/密钥实时拉取供应商模型列表。
     * 项目覆盖只存模型名、凭据沿用系统绑定条目，故候选必须来自该条目。
     * 仅返回模型名与条目名，不下发条目 id/endpoint/API Key；未绑定或协议不支持拉取时 success=false + 原因。
     */
    @GetMapping("/model-options/live")
    public ResponseEntity<Map<String, Object>> getLiveModelOptions(@RequestParam String slot) {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("slot", slot);
        AiPurpose purpose = slotPurpose(slot);
        if (purpose == null) {
            result.put("success", false);
            result.put("message", "未知模型槽位：" + slot + "（可选：audit / rag / embedding）");
            return ResponseEntity.badRequest().body(result);
        }
        AiModelRouter.Resolution resolution = aiModelRouter.resolveQuietly(purpose);
        if (resolution == null || resolution.getEntry() == null) {
            result.put("success", false);
            result.put("message", purpose.getLabel() + " 未绑定可用的模型条目，请先到 "
                    + AiModelRouter.NEW_SETTINGS_PAGE_HINT + " 完成用途分配");
            return ResponseEntity.ok(result);
        }
        Map<String, Object> fetched = registryService.listEntryModels(resolution.getEntry().getId());
        result.put("success", Boolean.TRUE.equals(fetched.get("success")));
        result.put("models", fetched.getOrDefault("models", Collections.emptyList()));
        result.put("count", fetched.getOrDefault("count", 0));
        result.put("entryName", resolution.getEntry().getEntryName());
        if (fetched.get("message") != null) {
            result.put("message", fetched.get("message"));
        }
        return ResponseEntity.ok(result);
    }

    /** 槽位标识 → 用途绑定；未知槽位返回 null。 */
    private static AiPurpose slotPurpose(String slot) {
        switch (slot == null ? "" : slot.trim().toLowerCase(Locale.ROOT)) {
            case "audit":
                return AiPurpose.AUDIT_LLM;
            case "rag":
                return AiPurpose.RAG_LLM;
            case "embedding":
                return AiPurpose.RAG_EMBEDDING;
            default:
                return null;
        }
    }

    private Map<String, Object> slotOptions(List<AiPurpose> purposes, List<String> legacyEnvKeys,
                                            String defaultModel) {
        List<Map<String, String>> options = new ArrayList<>();
        for (AiPurpose purpose : purposes) {
            AiModelRouter.Resolution resolution = aiModelRouter.resolveQuietly(purpose);
            if (resolution == null || resolution.getBinding() == null) {
                continue;
            }
            String model = resolution.getBinding().getModelName();
            String entryName = resolution.getEntry() != null
                    ? resolution.getEntry().getEntryName() : null;
            addOptionRow(options, model, entryName);
        }
        for (String key : legacyEnvKeys) {
            addOptionRow(options, read(key, ""), null);
        }
        Map<String, Object> slot = new LinkedHashMap<>();
        slot.put("defaultModel", defaultModel == null ? "" : defaultModel);
        slot.put("options", options);
        return slot;
    }

    private void addOptionRow(List<Map<String, String>> options, String model, String entryName) {
        if (model == null || model.trim().isEmpty()) {
            return;
        }
        String value = model.trim();
        for (Map<String, String> existing : options) {
            if (value.equals(existing.get("model"))) {
                return;
            }
        }
        Map<String, String> row = new LinkedHashMap<>();
        row.put("model", value);
        row.put("entryName", entryName == null ? "" : entryName.trim());
        row.put("label", entryName != null && !entryName.trim().isEmpty()
                ? entryName.trim() + " · " + value : value);
        options.add(row);
    }

    private List<Map<String, String>> configuredModels(String type) {
        Map<String, String> cfg = registryCompat.readModelSelection();
        List<Map<String, String>> result = new ArrayList<>();
        if ("embedding".equalsIgnoreCase(type)) {
            addModelOption(result, cfg.getOrDefault("embeddingModel", ""),
                    cfg.getOrDefault("embeddingProvider", ""));
            return result;
        }
        addModelOption(result, cfg.getOrDefault("llmModelAudit", ""), "");
        addModelOption(result, read("LLM_AUDIT_MODEL", ""), "");
        addModelOption(result, cfg.getOrDefault("llmModelRag", ""), "");
        addModelOption(result, read("LLM_RAG_MODEL", ""), "");
        return result;
    }

    private void addModelOption(List<Map<String, String>> result, String model, String provider) {
        if (model == null || model.trim().isEmpty()) {
            return;
        }
        String value = model.trim();
        for (Map<String, String> existing : result) {
            if (value.equals(existing.get("value"))) {
                return;
            }
        }
        Map<String, String> row = new LinkedHashMap<>();
        row.put("value", value);
        row.put("label", value);
        row.put("provider", provider == null ? "" : provider.trim());
        result.add(row);
    }

    private String read(String key, String defaultVal) {
        return envRepo.findByVarName(key)
                .filter(e -> e.isEnabled() && e.getVarValue() != null && !e.getVarValue().isEmpty())
                .map(EnvVariable::getVarValue)
                .orElse(defaultVal);
    }

    private void write(String key, String value, String desc) {
        EnvVariable ev = envRepo.findByVarName(key).orElse(new EnvVariable());
        ev.setVarName(key);
        ev.setVarValue(value == null ? "" : value.trim());
        ev.setVarType("STRING");
        ev.setEnabled(true);
        if (ev.getVarDescription() == null || ev.getVarDescription().isEmpty()) {
            ev.setVarDescription(desc);
        }
        envRepo.save(ev);
    }
}
