package com.codeaudit.code_audit_backend.audit.ai.rag;

import com.codeaudit.code_audit_backend.audit.ai.engine.LlmProtocol;
import com.codeaudit.code_audit_backend.audit.ai.engine.SharedModelConfig;
import com.codeaudit.code_audit_backend.audit.ai.engine.SharedModelConfigResolver;
import com.codeaudit.code_audit_backend.audit.ai.engine.SharedModelConfigStore;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.aiprovider.AiModelRouter;
import com.codeaudit.code_audit_backend.service.aiprovider.AiPurpose;
import com.codeaudit.code_audit_backend.service.impl.ProjectConfigServiceImpl;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * 同源 embedding：OpenAI 兼容 /embeddings；失败或不支持的协议回退哈希向量。
 */
@Service
@Slf4j
public class LocalRagEmbeddingService {

    public static final String SOURCE_OPENAI = "openai";
    public static final String SOURCE_HASH = "hash";
    private static final int BATCH = 8;

    private final SharedModelConfigResolver modelConfigResolver;
    private final EnvVariableRepository envVariableRepository;
    private final AiModelRouter aiModelRouter;
    private final ProjectConfigService projectConfigService;

    public LocalRagEmbeddingService(SharedModelConfigResolver modelConfigResolver,
                                    EnvVariableRepository envVariableRepository,
                                    AiModelRouter aiModelRouter,
                                    ProjectConfigService projectConfigService) {
        this.modelConfigResolver = modelConfigResolver;
        this.envVariableRepository = envVariableRepository;
        this.aiModelRouter = aiModelRouter;
        this.projectConfigService = projectConfigService;
    }

    public String preferredSource() {
        SharedModelConfig cfg = resolve();
        if (cfg != null && cfg.isOk() && cfg.getProtocol() == LlmProtocol.OPENAI_COMPATIBLE
                && StringUtils.hasText(cfg.getEndpoint()) && StringUtils.hasText(cfg.getApiKey())) {
            return SOURCE_OPENAI;
        }
        return SOURCE_HASH;
    }

    public String embeddingModelName() {
        return embeddingModelName(null);
    }

    /**
     * 嵌入模型名解析：项目级覆盖（扫描配置页）优先，其次 RAG_EMBEDDING 绑定（T3）、
     * 旧 env 键，最后回退共享审计模型/默认值。
     */
    public String embeddingModelName(Long projectId) {
        String projectOverride = projectEmbeddingModelOverride(projectId);
        if (projectOverride != null) {
            return projectOverride;
        }
        // 用途绑定优先（T3）：RAG_EMBEDDING 绑定的模型名，其次旧 env 键，最后回退共享审计模型/默认值
        AiModelRouter.Resolution bound = aiModelRouter != null
                ? aiModelRouter.resolveQuietly(AiPurpose.RAG_EMBEDDING) : null;
        if (bound != null && StringUtils.hasText(bound.getBinding().getModelName())) {
            return bound.getBinding().getModelName().trim();
        }
        String named = readEnv("DIFY_EMBEDDING_MODEL");
        if (StringUtils.hasText(named)) {
            return named.trim();
        }
        named = readEnv(SharedModelConfigStore.KEY_RAG_MODEL);
        if (StringUtils.hasText(named)) {
            return named.trim();
        }
        SharedModelConfig cfg = resolve();
        return cfg != null && StringUtils.hasText(cfg.getModel()) ? cfg.getModel().trim() : "text-embedding-3-small";
    }

    public List<float[]> embedTexts(List<String> texts) {
        return embedTexts(texts, (String) null);
    }

    public List<float[]> embedTexts(List<String> texts, Long projectId) {
        return embedTexts(texts, embeddingModelName(projectId));
    }

    private List<float[]> embedTexts(List<String> texts, String model) {
        if (texts == null || texts.isEmpty()) {
            return Collections.emptyList();
        }
        SharedModelConfig cfg = resolve();
        if (cfg == null || !cfg.isOk() || cfg.getProtocol() != LlmProtocol.OPENAI_COMPATIBLE) {
            return hashAll(texts);
        }
        List<float[]> out = new ArrayList<float[]>(texts.size());
        for (int start = 0; start < texts.size(); start += BATCH) {
            int end = Math.min(texts.size(), start + BATCH);
            List<String> batch = texts.subList(start, end);
            List<float[]> vectors = OpenAiCompatibleEmbeddingClient.embed(
                    cfg.getEndpoint(), cfg.getApiKey(), model, batch);
            if (vectors == null || vectors.size() != batch.size()) {
                log.warn("上游 embeddings 失败，本批回退哈希 start={} size={}", start, batch.size());
                out.addAll(hashAll(batch));
            } else {
                out.addAll(vectors);
            }
        }
        return out;
    }

    public float[] embedQuery(String text, String indexSource) {
        return embedQuery(text, indexSource, null);
    }

    /**
     * 查询侧嵌入：indexModel 为索引构建时记录的模型名，非空时以它为准——
     * 保证查询向量与索引向量同空间（系统绑定/项目覆盖变更后旧索引仍可检索）；
     * 为空时按当前生效模型（项目覆盖 > 系统绑定）。
     */
    public float[] embedQuery(String text, String indexSource, String indexModel) {
        if (!SOURCE_OPENAI.equals(indexSource)) {
            return HashedEmbedding.embed(text);
        }
        String model = StringUtils.hasText(indexModel) ? indexModel.trim() : embeddingModelName(null);
        List<float[]> one = embedTexts(Collections.singletonList(text == null ? "" : text), model);
        if (one == null || one.isEmpty() || one.get(0) == null) {
            return HashedEmbedding.embed(text);
        }
        return one.get(0);
    }

    /** 项目级嵌入模型覆盖；null/空/读配置失败均返回 null（跟随系统绑定）。 */
    private String projectEmbeddingModelOverride(Long projectId) {
        if (projectId == null || projectId <= 0 || projectConfigService == null) {
            return null;
        }
        try {
            ProjectConfigDTO config = projectConfigService.getProjectConfigByProjectId(projectId);
            return config != null
                    ? ProjectConfigServiceImpl.normalizeModelOverride(config.getAiEmbeddingModel())
                    : null;
        } catch (Exception e) {
            log.warn("读取项目嵌入模型覆盖失败，回退系统绑定 projectId={}: {}", projectId, e.getMessage());
            return null;
        }
    }

    private SharedModelConfig resolve() {
        if (modelConfigResolver == null) {
            return null;
        }
        try {
            return modelConfigResolver.resolve(null);
        } catch (Exception e) {
            return null;
        }
    }

    private String readEnv(String key) {
        if (envVariableRepository == null || key == null) {
            return "";
        }
        try {
            return envVariableRepository.findByVarName(key)
                    .filter(e -> e.isEnabled() && e.getVarValue() != null && !e.getVarValue().trim().isEmpty())
                    .map(e -> e.getVarValue().trim())
                    .orElse("");
        } catch (Exception e) {
            return "";
        }
    }

    private static List<float[]> hashAll(List<String> texts) {
        List<float[]> out = new ArrayList<float[]>(texts.size());
        for (int i = 0; i < texts.size(); i++) {
            out.add(HashedEmbedding.embed(texts.get(i)));
        }
        return out;
    }
}
