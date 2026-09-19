package com.codeaudit.code_audit_backend.audit.ai.rag;

import com.codeaudit.code_audit_backend.audit.ai.engine.LlmProtocol;
import com.codeaudit.code_audit_backend.audit.ai.engine.SharedModelConfig;
import com.codeaudit.code_audit_backend.audit.ai.engine.SharedModelConfigResolver;
import com.codeaudit.code_audit_backend.audit.ai.engine.SharedModelConfigStore;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import com.codeaudit.code_audit_backend.service.aiprovider.AiModelRouter;
import com.codeaudit.code_audit_backend.service.aiprovider.AiPurpose;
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

    public LocalRagEmbeddingService(SharedModelConfigResolver modelConfigResolver,
                                    EnvVariableRepository envVariableRepository,
                                    AiModelRouter aiModelRouter) {
        this.modelConfigResolver = modelConfigResolver;
        this.envVariableRepository = envVariableRepository;
        this.aiModelRouter = aiModelRouter;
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
        if (texts == null || texts.isEmpty()) {
            return Collections.emptyList();
        }
        SharedModelConfig cfg = resolve();
        if (cfg == null || !cfg.isOk() || cfg.getProtocol() != LlmProtocol.OPENAI_COMPATIBLE) {
            return hashAll(texts);
        }
        String model = embeddingModelName();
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
        if (!SOURCE_OPENAI.equals(indexSource)) {
            return HashedEmbedding.embed(text);
        }
        List<float[]> one = embedTexts(Collections.singletonList(text == null ? "" : text));
        if (one == null || one.isEmpty() || one.get(0) == null) {
            return HashedEmbedding.embed(text);
        }
        return one.get(0);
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
