package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.entity.EnvVariable;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import com.codeaudit.code_audit_backend.service.aiprovider.AiModelRegistryCompatService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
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

    @GetMapping
    public ResponseEntity<Map<String, String>> getConfig() {
        return ResponseEntity.ok(registryCompat.readModelSelection());
    }

    @PutMapping
    @Transactional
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
