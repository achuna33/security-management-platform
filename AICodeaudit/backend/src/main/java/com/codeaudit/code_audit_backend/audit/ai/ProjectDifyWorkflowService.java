package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResultMaps;

import com.codeaudit.code_audit_backend.audit.ai.supplement.SupplementInDifyPolicy;
import com.codeaudit.code_audit_backend.config.DifyRuntimeConfig;
import com.codeaudit.code_audit_backend.entity.EnvVariable;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.service.DifyWorkflowSyncService;
import com.codeaudit.code_audit_backend.utils.DifyStreamClient;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 按项目确保 Dify 工作流（API Key）就绪：有知识库则绑定 dataset；无知识库则创建不含检索节点的工作流。
 */
@Service
@Slf4j
@RequiredArgsConstructor
public class ProjectDifyWorkflowService {

    private static final String KEY_LLM_AUDIT = "DIFY_LLM_MODEL_AUDIT";
    private static final String KEY_LLM_RAG = "DIFY_LLM_MODEL_RAG";

    private final ProjectRepository projectRepository;
    private final DifyWorkflowSyncService difyWorkflowSyncService;
    private final EnvVariableRepository envVariableRepository;
    private final Environment environment;
    private final SupplementInDifyPolicy supplementInDifyPolicy;

    public boolean hasProjectApiKey(Long projectId) {
        if (projectId == null || projectId <= 0) {
            return false;
        }
        return projectRepository.findById(projectId)
                .map(Project::getDifyApiKey)
                .map(String::trim)
                .filter(k -> !k.isEmpty())
                .isPresent();
    }

    public String readAuditModel() {
        return readEnvValue(KEY_LLM_AUDIT, "");
    }

    public String readRagModel() {
        return readEnvValue(KEY_LLM_RAG, "");
    }

    /**
     * 查询项目 Dify 工作流就绪状态（不创建）。
     */
    public Map<String, Object> getReadiness(Long projectId) {
        Map<String, Object> status = new LinkedHashMap<String, Object>();
        status.put("projectId", projectId);
        boolean hasApiKey = hasProjectApiKey(projectId);
        String auditModel = readAuditModel();
        String ragModel = readRagModel();
        boolean hasAuditModel = StringUtils.hasText(auditModel);
        status.put("hasApiKey", hasApiKey);
        status.put("hasAuditModel", hasAuditModel);
        status.put("llmModelAudit", auditModel);
        status.put("llmModelRag", ragModel);
        status.put("ready", hasApiKey);
        // 无工作流时必须先配置审计模型，再创建流程
        status.put("needsConfig", !hasApiKey && !hasAuditModel);
        status.put("needsEnsure", !hasApiKey && hasAuditModel);

        Project project = projectId != null && projectId > 0
                ? projectRepository.findById(projectId).orElse(null)
                : null;
        if (project == null && projectId != null && projectId > 0) {
            status.put("ready", false);
            status.put("needsConfig", false);
            status.put("needsEnsure", false);
            status.put("message", "项目不存在");
            return status;
        }
        if (project != null) {
            status.put("systemId", project.getSystemId());
            status.put("hasDataset", StringUtils.hasText(project.getRagDatasetId()));
            status.put("difyDslAppId", project.getDifyDslAppId() == null ? "" : project.getDifyDslAppId());
        }
        if (hasApiKey) {
            status.put("message", "项目 Dify 工作流已就绪");
        } else if (!hasAuditModel) {
            status.put("message", "项目尚未创建 Dify 工作流，请先配置代码审计模型后再创建");
        } else {
            status.put("message", "已配置审计模型，可创建项目 Dify 工作流");
        }
        boolean supplementEnabled = projectId != null && supplementInDifyPolicy != null
                && supplementInDifyPolicy.isEnabled(projectId);
        status.put("supplementInDify", supplementEnabled);
        status.put("dslFlavor", supplementEnabled
                ? DifyWorkflowSyncService.DSL_FLAVOR_SUPPLEMENT
                : DifyWorkflowSyncService.DSL_FLAVOR_DEFAULT);
        if (supplementEnabled && hasApiKey) {
            status.put("needsSupplementResync", true);
            status.put("message", "灰度补码开启：下次 ensure 将强制按备用补码模版重同步");
        }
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
        boolean hasApiKey = hasProjectApiKey(projectId);
        boolean forceWorkflowSync = hasExplicitModelSelection(modelSnapshot);
        boolean forceSupplementTemplateSync = supplementInDifyPolicy != null
                && supplementInDifyPolicy.isEnabled(projectId);
        if (hasApiKey && !forceWorkflowSync && !forceSupplementTemplateSync) {
            return null;
        }
        Long systemId = project.getSystemId();
        if (systemId == null) {
            return "缺少系统ID，无法创建 Dify 工作流";
        }
        String effectiveAuditModel = firstNonBlank(
                modelSnapshot != null ? modelSnapshot.getLlmModelAudit() : null,
                readAuditModel());
        if (!StringUtils.hasText(effectiveAuditModel)) {
            return "缺少代码审计模型配置（DIFY_LLM_MODEL_AUDIT），请先选择模型后再创建工作流";
        }
        String datasetId = project.getRagDatasetId() == null ? "" : project.getRagDatasetId().trim();
        boolean bare = datasetId.isEmpty();
        if (forceSupplementTemplateSync) {
            log.info("灰度补码开启，强制按备用补码模版同步工作流 projectId={} bare={}", projectId, bare);
        } else if (hasApiKey) {
            log.info("项目已存在 Dify API Key，按本次所选模型重同步工作流 projectId={} bare={} auditModel={} auditProvider={} ragModel={} ragProvider={}",
                    projectId,
                    bare,
                    modelSnapshot != null ? modelSnapshot.getLlmModelAudit() : null,
                    modelSnapshot != null ? modelSnapshot.getLlmModelAuditProvider() : null,
                    modelSnapshot != null ? modelSnapshot.getLlmModelRag() : null,
                    modelSnapshot != null ? modelSnapshot.getLlmModelRagProvider() : null);
        } else {
            log.info("项目缺少 Dify API Key，开始{} projectId={}",
                    bare ? "创建无知识库工作流" : "同步含知识库工作流", projectId);
        }

        Map<String, Object> sync = bare
                ? difyWorkflowSyncService.syncProjectBareDsl(projectId, systemId, modelSnapshot)
                : difyWorkflowSyncService.syncProjectDatasetDsl(projectId, systemId, datasetId, modelSnapshot);

        if (forceWorkflowSync || forceSupplementTemplateSync) {
            if (Boolean.TRUE.equals(sync.get("success"))) {
                log.info("项目 Dify 工作流已同步 projectId={} bare={} dslFlavor={}",
                        projectId, bare, sync.get("dslFlavor"));
                return null;
            }
            Object msg = sync.get("message");
            String detail = msg == null ? "" : String.valueOf(msg).trim();
            if (detail.isEmpty()) {
                detail = forceSupplementTemplateSync
                        ? "按备用补码模版同步 Dify 工作流失败"
                        : "按所选模型同步 Dify 工作流失败";
            }
            return detail;
        }
        if (hasProjectApiKey(projectId)) {
            log.info("项目 Dify 工作流就绪 projectId={} bare={} dslFlavor={}",
                    projectId, bare, sync.get("dslFlavor"));
            return null;
        }
        if (Boolean.TRUE.equals(sync.get("success")) && hasProjectApiKey(projectId)) {
            return null;
        }
        Object msg = sync.get("message");
        String detail = msg == null ? "" : String.valueOf(msg).trim();
        if (detail.isEmpty()) {
            detail = bare ? "无知识库工作流创建失败" : "Dify 工作流同步失败";
        }
        return detail;
    }

    private boolean hasExplicitModelSelection(HitDefectAuditModelSnapshot modelSnapshot) {
        if (modelSnapshot == null) {
            return false;
        }
        return StringUtils.hasText(modelSnapshot.getLlmModelAudit())
                || StringUtils.hasText(modelSnapshot.getLlmModelAuditProvider())
                || StringUtils.hasText(modelSnapshot.getLlmModelRag())
                || StringUtils.hasText(modelSnapshot.getLlmModelRagProvider());
    }

    /**
     * 确保就绪并返回结构化结果。
     */
    public Map<String, Object> ensureReadyDetailed(Long projectId) {
        return ensureReadyDetailed(projectId, null);
    }

    public Map<String, Object> ensureReadyDetailed(Long projectId, HitDefectAuditModelSnapshot modelSnapshot) {
        Map<String, Object> result = new LinkedHashMap<String, Object>(getReadiness(projectId));
        boolean forceSupplementTemplateSync = projectId != null && supplementInDifyPolicy != null
                && supplementInDifyPolicy.isEnabled(projectId);
        // 带显式模型选择时不短路：工作流已就绪也按新模型重同步，否则换模型后 Dify 端不更新
        boolean forceModelSync = hasExplicitModelSelection(modelSnapshot);
        if (Boolean.TRUE.equals(result.get("ready")) && !forceSupplementTemplateSync && !forceModelSync) {
            result.put("success", true);
            result.put("created", false);
            return result;
        }
        boolean created = !hasProjectApiKey(projectId);
        String err = ensureReady(projectId, modelSnapshot);
        result.putAll(getReadiness(projectId));
        if (err == null && Boolean.TRUE.equals(result.get("ready"))) {
            result.put("success", true);
            result.put("created", created);
            result.put("message", forceSupplementTemplateSync
                    ? "已按备用补码模版同步项目 Dify 工作流"
                    : (created ? "已创建项目 Dify 工作流" : "项目 Dify 工作流已就绪"));
        } else {
            ErrorResultMaps.markFailed(result, ErrorCode.BAD_REQUEST, err != null ? err : "工作流创建失败");
            result.put("created", false);
        }
        return result;
    }

    public DifyStreamClient resolveStreamClient(Long projectId) {
        String apiUrl = readEnvValue("DIFY_API_URL", "http://localhost:80/v1/chat-messages");
        if (projectId == null || projectId <= 0) {
            return new DifyStreamClient(readEnvValue("DIFY_API_KEY", ""), apiUrl);
        }
        String err = ensureReady(projectId);
        if (err != null) {
            throw new IllegalStateException(
                    "项目 Dify 工作流未就绪" + (err.isEmpty() ? "" : "：" + err));
        }
        final long pid = projectId;
        return new DifyStreamClient(
                () -> projectRepository.findById(pid)
                        .map(p -> p.getDifyApiKey() == null ? "" : p.getDifyApiKey().trim())
                        .filter(key -> !key.isEmpty())
                        .orElseThrow(() -> new IllegalStateException("项目 Dify 工作流未就绪")),
                () -> apiUrl
        );
    }

    private String readEnvValue(String key, String defaultValue) {
        return DifyRuntimeConfig.readValue(environment, envVariableRepository, key, defaultValue);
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
