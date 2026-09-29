package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResultMaps;

import com.codeaudit.code_audit_backend.audit.ai.engine.SharedModelConfig;
import com.codeaudit.code_audit_backend.audit.ai.engine.SharedModelConfigResolver;
import com.codeaudit.code_audit_backend.config.EnvConfig;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.aiprovider.AiModelRegistryCompatService;
import com.codeaudit.code_audit_backend.service.aiprovider.AiPurpose;
import com.codeaudit.code_audit_backend.service.impl.ProjectConfigServiceImpl;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 项目自建 Agent 就绪检查。就绪 = 共享/独立模型配置可解析。
 */
@Service
@Slf4j
@RequiredArgsConstructor
public class NativeAgentReadinessService {

    private static final String KEY_LLM_AUDIT = "DIFY_LLM_MODEL_AUDIT";
    private static final String KEY_LLM_RAG = "DIFY_LLM_MODEL_RAG";

    private final ProjectRepository projectRepository;
    private final EnvVariableRepository envVariableRepository;
    private final Environment environment;
    private final SharedModelConfigResolver modelConfigResolver;
    private final AiModelRegistryCompatService registryCompat;
    private final ProjectConfigService projectConfigService;

    public boolean hasProjectApiKey(Long projectId) {
        return isNativeAgentReady(null);
    }

    public String readAuditModel() {
        return registryCompat.boundModelOrEnv(AiPurpose.AUDIT_LLM, KEY_LLM_AUDIT);
    }

    public String readRagModel() {
        return registryCompat.boundModelOrEnv(AiPurpose.RAG_LLM, KEY_LLM_RAG);
    }

    /**
     * 查询项目自建 Agent 是否可跑（不创建任何外部工作流）。
     */
    public Map<String, Object> getReadiness(Long projectId) {
        Map<String, Object> status = new LinkedHashMap<String, Object>();
        status.put("projectId", projectId);
        Project project = projectId != null && projectId > 0
                ? projectRepository.findById(projectId).orElse(null)
                : null;
        if (project == null && projectId != null && projectId > 0) {
            status.put("ready", false);
            status.put("hasApiKey", false);
            status.put("hasAuditModel", false);
            status.put("needsConfig", false);
            status.put("needsEnsure", false);
            status.put("message", "项目不存在");
            return status;
        }
        // 项目级模型覆盖（扫描配置页）：就绪检查与展示均按项目生效模型（覆盖 > 系统绑定）
        ProjectConfigDTO projectConfig = projectConfigOf(projectId);
        String auditOverride = projectConfig != null
                ? ProjectConfigServiceImpl.normalizeModelOverride(projectConfig.getAiAuditModel()) : null;
        String ragOverride = projectConfig != null
                ? ProjectConfigServiceImpl.normalizeModelOverride(projectConfig.getAiRagModel()) : null;
        SharedModelConfig resolved = resolveModel(auditOverride);
        boolean ready = resolved != null && resolved.isOk();
        String auditModel = firstNonBlank(resolved != null ? resolved.getModel() : null, readAuditModel());
        String ragModel = firstNonBlank(ragOverride, readRagModel());
        boolean hasAuditModel = StringUtils.hasText(auditModel);
        status.put("hasApiKey", ready);
        status.put("hasAuditModel", hasAuditModel);
        status.put("llmModelAudit", auditModel);
        status.put("llmModelRag", ragModel);
        status.put("ready", ready);
        status.put("needsConfig", !ready);
        status.put("needsEnsure", false);
        status.put("engine", "NATIVE");
        if (project != null) {
            status.put("systemId", project.getSystemId());
            status.put("hasDataset", false);
        }
        if (ready) {
            status.put("message", "自建 Agent 已就绪（直连模型，无需 Dify 工作流）");
        } else {
            String detail = resolved != null && StringUtils.hasText(resolved.getMessage())
                    ? resolved.getMessage()
                    : "请到 设置→模型与密钥 绑定代码审计用途并填写条目端点、API Key";
            status.put("message", detail);
        }
        status.put("supplementInDify", false);
        status.put("dslFlavor", "native");
        return status;
    }

    /**
     * @return null 表示已就绪；非 null 为失败原因
     */
    public String ensureReady(Long projectId) {
        return ensureReady(projectId, null);
    }

    public String ensureReady(Long projectId, HitDefectAuditModelSnapshot modelSnapshot) {
        if (projectId == null || projectId <= 0) {
            return null;
        }
        Project project = projectRepository.findById(projectId).orElse(null);
        if (project == null) {
            return "项目不存在";
        }
        String snapshotModel = modelSnapshot != null ? modelSnapshot.getLlmModelAudit() : null;
        String snapshotProvider = modelSnapshot != null ? modelSnapshot.getLlmModelAuditProvider() : null;
        // 无显式快照时按项目生效模型校验（覆盖 > 系统绑定），与 auditBatch 实际解析口径一致
        if (!StringUtils.hasText(snapshotModel)) {
            ProjectConfigDTO projectConfig = projectConfigOf(projectId);
            snapshotModel = projectConfig != null
                    ? ProjectConfigServiceImpl.normalizeModelOverride(projectConfig.getAiAuditModel()) : null;
        }
        SharedModelConfig resolved = resolveModel(snapshotModel, snapshotProvider);
        if (resolved != null && resolved.isOk()) {
            return null;
        }
        return resolved != null && StringUtils.hasText(resolved.getMessage())
                ? resolved.getMessage()
                : "自建 Agent 未配置模型，请到 设置→模型与密钥 完成用途绑定";
    }

    public Map<String, Object> ensureReadyDetailed(Long projectId) {
        return ensureReadyDetailed(projectId, null);
    }

    public Map<String, Object> ensureReadyDetailed(Long projectId, HitDefectAuditModelSnapshot modelSnapshot) {
        Map<String, Object> result = new LinkedHashMap<String, Object>(getReadiness(projectId));
        String err = ensureReady(projectId, modelSnapshot);
        result.putAll(getReadiness(projectId));
        if (err == null && Boolean.TRUE.equals(result.get("ready"))) {
            result.put("success", true);
            result.put("created", false);
            result.put("message", "自建 Agent 已就绪");
        } else {
            ErrorResultMaps.markFailed(result, ErrorCode.BAD_REQUEST,
                    err != null ? err : "自建 Agent 未就绪");
            result.put("created", false);
        }
        return result;
    }

    private boolean isNativeAgentReady(HitDefectAuditModelSnapshot modelSnapshot) {
        String snapshotModel = modelSnapshot != null ? modelSnapshot.getLlmModelAudit() : null;
        String snapshotProvider = modelSnapshot != null ? modelSnapshot.getLlmModelAuditProvider() : null;
        SharedModelConfig resolved = resolveModel(snapshotModel, snapshotProvider);
        return resolved != null && resolved.isOk();
    }

    private SharedModelConfig resolveModel(String snapshotModel) {
        return resolveModel(snapshotModel, null);
    }

    private SharedModelConfig resolveModel(String snapshotModel, String snapshotProvider) {
        if (modelConfigResolver == null) {
            return SharedModelConfig.fail(ErrorCode.ENGINE_NOT_CONFIGURED, "模型解析器未装配");
        }
        return modelConfigResolver.resolve(snapshotModel, snapshotProvider, null);
    }

    private String readEnvValue(String key, String defaultValue) {
        return EnvConfig.readValue(environment, envVariableRepository, key, defaultValue);
    }

    private ProjectConfigDTO projectConfigOf(Long projectId) {
        if (projectId == null || projectId <= 0 || projectConfigService == null) {
            return null;
        }
        try {
            return projectConfigService.getProjectConfigByProjectId(projectId);
        } catch (Exception e) {
            log.warn("读取项目模型覆盖失败，按系统绑定处理 projectId={}: {}", projectId, e.getMessage());
            return null;
        }
    }

    private String firstNonBlank(String... values) {
        if (values == null) {
            return "";
        }
        for (String value : values) {
            if (StringUtils.hasText(value)) {
                return value.trim();
            }
        }
        return "";
    }
}
