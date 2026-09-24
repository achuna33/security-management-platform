package com.codeaudit.code_audit_backend.analysis.aimem;

import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.audit.ai.engine.SharedModelConfig;
import com.codeaudit.code_audit_backend.audit.ai.engine.SharedModelConfigResolver;
import com.codeaudit.code_audit_backend.audit.ai.skill.AuditSkillRegistry;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Service
@RequiredArgsConstructor
public class AiMemScanStrategyService {

    private final AiMemEngineProperties properties;
    private final AuditSkillRegistry auditSkillRegistry;
    private final SharedModelConfigResolver modelConfigResolver;
    private final AiMemDocumentStore aiMemDocumentStore;

    public Map<String, Object> currentStrategy() {
        Map<String, Object> view = new LinkedHashMap<String, Object>();
        view.put("engine", AnalysisEngineCodes.AI_MEM);
        view.put("engineLabel", "AI 技能引擎");
        boolean cli = properties.isCliEnabled();
        boolean agent = properties.isAgentEnabled() && !cli;
        String execution = cli ? "CLI" : (agent ? "PI_AGENT" : "ONE_SHOT");
        view.put("execution", execution);
        view.put("executionLabel", executionLabel(execution));
        view.put("skipCallGraph", Boolean.TRUE);
        view.put("agentEnabled", Boolean.valueOf(properties.isAgentEnabled()));
        view.put("cliEnabled", Boolean.valueOf(cli));
        view.put("maxTurns", Integer.valueOf(properties.getAgentMaxTurns()));
        view.put("maxFiles", Integer.valueOf(properties.getMaxFiles()));
        view.put("maxFileChars", Integer.valueOf(properties.getMaxFileChars()));
        view.put("maxFindings", Integer.valueOf(properties.getMaxFindings()));
        view.put("tools", Arrays.asList("read", "grep", "find", "audit_pass", "submit_findings"));
        view.put("skills", skillViews());
        view.put("model", modelView());
        view.put("notes", Arrays.asList(
                "不构建 Neo4j 调用图，不跑默认污点三条件。",
                "系统提示只放 skill 目录；playbook / 语言画像按工具 read 加载。",
                "COMPLETE 需要 receipt-backed passLedger 与 finding/evidence read 范围关联；grep 命中不能替代 read。",
                "检测安全级别、AI 全量漏洞审计仅作用于默认 SAST / Dify 漏洞审计，不改变本引擎。"
        ));
        return view;
    }

    private static String executionLabel(String execution) {
        if ("CLI".equals(execution)) {
            return "外部 CLI";
        }
        if ("ONE_SHOT".equals(execution)) {
            return "一次性 Prompt（playbook 摘录）";
        }
        return "Pi Agent（渐进式 Skill + 工具循环）";
    }

    private List<Map<String, Object>> skillViews() {
        PiSkillCatalog catalog = PiSkillCatalog.load(auditSkillRegistry, aiMemDocumentStore);
        List<Map<String, Object>> skills = new ArrayList<Map<String, Object>>();
        List<PiSkillCatalog.SkillEntry> entries = catalog.skills();
        for (int i = 0; i < entries.size(); i++) {
            PiSkillCatalog.SkillEntry entry = entries.get(i);
            Map<String, Object> item = new LinkedHashMap<String, Object>();
            item.put("name", entry.name());
            item.put("description", entry.description());
            item.put("location", entry.location());
            skills.add(item);
        }
        return skills;
    }

    private Map<String, Object> modelView() {
        Map<String, Object> model = new LinkedHashMap<String, Object>();
        SharedModelConfig resolved;
        try {
            resolved = modelConfigResolver != null
                    ? modelConfigResolver.resolve(null, null, null)
                    : null;
        } catch (Exception e) {
            model.put("ready", Boolean.FALSE);
            model.put("message", e.getMessage() == null ? "模型解析失败" : e.getMessage());
            return model;
        }
        if (resolved == null) {
            model.put("ready", Boolean.FALSE);
            model.put("message", "模型解析器未装配");
            return model;
        }
        model.put("ready", Boolean.valueOf(resolved.isOk()));
        model.put("message", resolved.getMessage() == null ? "" : resolved.getMessage());
        model.put("source", resolved.getSource());
        model.put("providerId", resolved.getProviderId());
        model.put("protocol", resolved.getProtocol() != null ? resolved.getProtocol().name() : null);
        model.put("model", resolved.getModel());
        model.put("endpoint", resolved.getEndpoint());
        return model;
    }
}
