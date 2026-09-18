package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.entity.EnvVariable;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.env.Environment;
import org.springframework.http.ResponseEntity;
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
 * 审计页模型名读写。列表来自本地 env_variables，不再查询 Dify。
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
    private final Environment environment;

    @GetMapping
    public ResponseEntity<Map<String, String>> getConfig() {
        Map<String, String> cfg = new LinkedHashMap<>();
        cfg.put("llmModelRag", read(KEY_LLM_RAG, ""));
        cfg.put("llmModelAudit", read(KEY_LLM_AUDIT, ""));
        cfg.put("embeddingModel", read(KEY_EMBED_MODEL, ""));
        cfg.put("embeddingProvider", read(KEY_EMBED_PROVIDER, ""));
        return ResponseEntity.ok(cfg);
    }

    @PutMapping
    @org.springframework.transaction.annotation.Transactional
    public ResponseEntity<Map<String, Object>> saveConfig(@RequestBody Map<String, String> body) {
        String llmRag = body.getOrDefault("llmModelRag", "");
        String llmAudit = body.getOrDefault("llmModelAudit", "");
        String embedModel = body.getOrDefault("embeddingModel", "");
        String embedProvider = body.getOrDefault("embeddingProvider", "");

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

        Map<String, Object> skipped = new LinkedHashMap<>();
        skipped.put("attempted", false);
        skipped.put("reason", "Dify 已拆除，模型仅写入本地 env_variables");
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
        List<Map<String, String>> result = new ArrayList<>();
        if ("embedding".equalsIgnoreCase(type)) {
            addModelOption(result, read(KEY_EMBED_MODEL, ""), read(KEY_EMBED_PROVIDER, ""));
            return result;
        }
        addModelOption(result, read(KEY_LLM_AUDIT, ""), "");
        addModelOption(result, read("LLM_AUDIT_MODEL", ""), "");
        addModelOption(result, read(KEY_LLM_RAG, ""), "");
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
