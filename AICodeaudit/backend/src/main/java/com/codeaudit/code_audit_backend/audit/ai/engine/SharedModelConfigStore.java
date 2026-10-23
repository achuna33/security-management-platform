package com.codeaudit.code_audit_backend.audit.ai.engine;

import com.codeaudit.code_audit_backend.entity.EnvVariable;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import com.codeaudit.code_audit_backend.security.SecurityAgentSecretCipher;
import com.codeaudit.code_audit_backend.service.aiprovider.AiModelRouter;
import com.codeaudit.code_audit_backend.service.aiprovider.AiPurpose;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.nio.charset.StandardCharsets;
import java.net.URI;
import java.net.URISyntaxException;
import java.security.MessageDigest;
import java.util.Locale;

/**
 * 共享模型配置存储：读路径注册表优先（T3 适配，开发设计方案-AI模型配置收敛 §3.4），
 * 无绑定/未迁移时回退旧中性键（版本回滚通道）。
 * <p>
 * 旧中性键：LLM_PROVIDER_ID / LLM_PROVIDER_ALIAS / LLM_PROVIDER_PROTOCOL / LLM_PROVIDER_ENDPOINT /
 * LLM_PROVIDER_API_KEY_ENC / LLM_AUDIT_MODEL / LLM_RAG_MODEL；迁移后由注册表条目+用途绑定承载。
 * <p>
 * Provider 匹配（§6 定稿）：trim/lower 后按精确短名、完整插件 ID、末段（providerTail）、
 * 路径包含匹配；输出 providerId + protocol + 协议默认 endpoint；tongyi/dashscope 按 §6.2 endpoint 分流。
 */
@Service
@Slf4j
@RequiredArgsConstructor
public class SharedModelConfigStore {

    public static final String KEY_PROVIDER_ID = "LLM_PROVIDER_ID";
    public static final String KEY_PROTOCOL = "LLM_PROVIDER_PROTOCOL";
    public static final String KEY_ALIAS = "LLM_PROVIDER_ALIAS";
    public static final String KEY_ENDPOINT = "LLM_PROVIDER_ENDPOINT";
    public static final String KEY_API_KEY_ENC = "LLM_PROVIDER_API_KEY_ENC";
    public static final String KEY_AUDIT_MODEL = "LLM_AUDIT_MODEL";
    public static final String KEY_RAG_MODEL = "LLM_RAG_MODEL";
    /** 迁移版本标记（§8.3：幂等 + 状态可识别） */
    public static final String KEY_MIGRATION_STATE = "LLM_SHARED_MIGRATION_V1_STATE";

    static final String LEGACY_KEY_PROVIDER = "DIFY_MODEL_PROVIDER";
    static final String LEGACY_KEY_ENDPOINT = "DIFY_MODEL_ENDPOINT";
    static final String LEGACY_KEY_API_KEY = "DIFY_MODEL_API_KEY";
    static final String LEGACY_KEY_CUSTOM_MODEL = "DIFY_CUSTOM_MODEL_NAME";
    static final String LEGACY_KEY_LLM_AUDIT = "DIFY_LLM_MODEL_AUDIT";
    static final String LEGACY_KEY_LLM_RAG = "DIFY_LLM_MODEL_RAG";

    // 协议默认 endpoint（§6.1；openai_api_compatible 通用网关无默认）
    static final String DEFAULT_ENDPOINT_ZHIPUAI = "https://open.bigmodel.cn/api/paas/v4";
    static final String DEFAULT_ENDPOINT_DASHSCOPE = "https://dashscope.aliyuncs.com";
    static final String DEFAULT_ENDPOINT_ANTHROPIC = "https://api.anthropic.com";

    private final EnvVariableRepository envRepo;
    private final SecurityAgentSecretCipher secretCipher;
    private final AiModelRouter aiModelRouter;

    /** findBindingByModelName 的查找顺序（确定性：审计用途优先）。 */
    private static final AiPurpose[] SNAPSHOT_MODEL_LOOKUP_PURPOSES =
            {AiPurpose.AUDIT_LLM, AiPurpose.RAG_LLM, AiPurpose.CHAT_LLM};

    /** Provider 匹配结果（§6 定稿输出）。 */
    public static final class ProviderMatch {
        public final String providerId;
        public final LlmProtocol protocol;
        /** 协议默认 endpoint；null 表示无默认（必须用户配置） */
        public final String defaultEndpoint;

        ProviderMatch(String providerId, LlmProtocol protocol, String defaultEndpoint) {
            this.providerId = providerId;
            this.protocol = protocol;
            this.defaultEndpoint = defaultEndpoint;
        }
    }

    /**
     * Dify provider 取值 → providerId + 协议（tongyi 分流依赖 endpoint，见 {@link #matchWithEndpoint}）。
     */
    public static ProviderMatch matchProvider(String provider) {
        String normalized = normalizeProvider(provider);
        if (normalized == null) {
            // 缺省视为 openai_api_compatible（与 AiModelSettingsService 默认一致）
            return new ProviderMatch("openai_api_compatible", LlmProtocol.OPENAI_COMPATIBLE, null);
        }
        String tail = providerTail(normalized);
        switch (tail) {
            case "openai":
            case "openai_api_compatible":
            case "openai-api-compatible":
            case "openai-compatible":
            case "openai_compatible":
                return new ProviderMatch("openai_api_compatible", LlmProtocol.OPENAI_COMPATIBLE, null);
            case "deepseek":
            case "moonshot":
                // 使用显式端点，保留供应商身份，避免同协议供应商之间误用模型快照。
                return new ProviderMatch(tail, LlmProtocol.OPENAI_COMPATIBLE, null);
            case "zhipuai":
            case "zhipu":
            case "glm":
            case "chatglm":
                return new ProviderMatch("zhipuai", LlmProtocol.OPENAI_COMPATIBLE, DEFAULT_ENDPOINT_ZHIPUAI);
            case "tongyi":
            case "dashscope":
            case "qwen":
                return new ProviderMatch("tongyi", LlmProtocol.DASHSCOPE, DEFAULT_ENDPOINT_DASHSCOPE);
            case "anthropic":
            case "claude":
                return new ProviderMatch("anthropic", LlmProtocol.ANTHROPIC, DEFAULT_ENDPOINT_ANTHROPIC);
            default:
                return null;
        }
    }

    /**
     * §6.2 分流：tongyi/dashscope 族 + OpenAI 兼容形态 endpoint（含 /compatible-mode，
     * 或以 /v1 结尾且不含 /services/aigc）→ OPENAI_COMPATIBLE；否则 DASHSCOPE。
     */
    public static ProviderMatch matchWithEndpoint(String provider, String endpoint) {
        ProviderMatch match = matchProvider(provider);
        if (match == null) {
            return null;
        }
        if ("tongyi".equals(match.providerId)) {
            String ep = endpoint == null ? "" : endpoint.trim().toLowerCase(Locale.ROOT);
            try {
                String path = new URI(ep).getRawPath();
                ep = path != null ? path : "";
            } catch (URISyntaxException ignored) {
                // Malformed endpoints are rejected by the HTTP client or settings validation.
            }
            while (ep.endsWith("/")) {
                ep = ep.substring(0, ep.length() - 1);
            }
            boolean compatibleShape = ep.contains("/compatible-mode")
                    || ((ep.endsWith("/v1") || ep.endsWith("/chat/completions"))
                    && !ep.contains("/services/aigc"));
            if (compatibleShape) {
                return new ProviderMatch("tongyi", LlmProtocol.OPENAI_COMPATIBLE, null);
            }
        }
        return match;
    }

    /** 生效 endpoint（§6.1）：①显式值 ②协议默认 ③空（由解析层快速失败）。 */
    public static String effectiveEndpoint(ProviderMatch match, String explicitEndpoint) {
        if (StringUtils.hasText(explicitEndpoint)) {
            return explicitEndpoint.trim();
        }
        return match != null && match.defaultEndpoint != null ? match.defaultEndpoint : "";
    }

    /** providerId + endpoint 的不可逆绑定指纹（§7.1，不暴露完整 endpoint）。 */
    public static String providerBinding(String providerId, String endpoint) {
        return sha256((providerId == null ? "" : providerId) + "|" + (endpoint == null ? "" : endpoint));
    }

    public static String sha256(String value) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            StringBuilder hex = new StringBuilder();
            for (byte b : digest.digest(value.getBytes(StandardCharsets.UTF_8))) {
                hex.append(Character.forDigit((b >> 4) & 0xF, 16))
                        .append(Character.forDigit(b & 0xF, 16));
            }
            return hex.substring(0, 32);
        } catch (Exception e) {
            return "";
        }
    }

    /**
     * 保存路径双写（覆盖式，最近一次保存为准，§5.2）：
     * 从 env_variables 的历史模型键读取并双写共享中性键；
     * provider/协议/端点/模型随本次值覆盖；ENC 仅在明文 Key 存在时加密覆盖，绝不清空既有 ENC。
     */
    public void syncFromEnvSettings() {
        sync(true);
    }

    /**
     * 迁移路径补齐（§8.3：条件更新，已有非空键不覆盖；幂等可重跑）。
     */
    public void migrateSharedKeys() {
        sync(false);
    }

    private void sync(boolean overwrite) {
        String explicitEndpoint = read(LEGACY_KEY_ENDPOINT, "").trim();
        String provider = read(LEGACY_KEY_PROVIDER, "").trim();
        ProviderMatch match = matchWithEndpoint(provider, explicitEndpoint);
        String effectiveEndpoint = match != null ? effectiveEndpoint(match, explicitEndpoint) : explicitEndpoint;

        write(KEY_PROVIDER_ID, match != null ? match.providerId : "", overwrite);
        write(KEY_ALIAS, provider, overwrite);
        // 协议未知时写空串（保留别名供错误提示），由解析层按 SHARED_PROVIDER_UNSUPPORTED 快速失败
        write(KEY_PROTOCOL, match != null ? match.protocol.name() : "", overwrite);
        write(KEY_ENDPOINT, effectiveEndpoint, overwrite);
        String apiKey = read(LEGACY_KEY_API_KEY, "").trim();
        if (StringUtils.hasText(apiKey) && (overwrite || !StringUtils.hasText(read(KEY_API_KEY_ENC, "")))) {
            try {
                write(KEY_API_KEY_ENC, secretCipher.encrypt(apiKey), true);
            } catch (Exception e) {
                log.warn("共享模型配置 API Key 加密失败，本次跳过密文副本更新: {}", e.getMessage());
            }
        }
        String auditModel = firstNonBlank(read(LEGACY_KEY_LLM_AUDIT, ""), read(LEGACY_KEY_CUSTOM_MODEL, ""));
        write(KEY_AUDIT_MODEL, auditModel, overwrite);
        write(KEY_RAG_MODEL, read(LEGACY_KEY_LLM_RAG, "").trim(), overwrite);
    }

    /** 迁移状态（startedAt/finishedAt/status），供启动任务互斥与幂等（§8.3）。 */
    public String readMigrationState() {
        return read(KEY_MIGRATION_STATE, "");
    }

    public void writeMigrationState(String stateJson) {
        EnvVariable ev = envRepo.findByVarName(KEY_MIGRATION_STATE).orElse(new EnvVariable());
        ev.setVarName(KEY_MIGRATION_STATE);
        ev.setVarValue(stateJson);
        ev.setVarType("JSON");
        ev.setEnabled(true);
        ev.setVarDescription("共享模型配置迁移状态 v1");
        envRepo.save(ev);
    }

    /** 读取共享配置（注册表 AUDIT_LLM 绑定优先；无绑定回退旧中性键——回滚通道）。 */
    public SharedModelConfig readShared() {
        SharedModelConfig fromRegistry = readFromRegistry(AiPurpose.AUDIT_LLM);
        if (fromRegistry != null) {
            return fromRegistry;
        }
        return readSharedLegacy();
    }

    /** 技能引擎 SHARED 读路径：与代码审计共用 AUDIT_LLM 绑定 → 旧中性键。 */
    public SharedModelConfig readSharedForSkill() {
        SharedModelConfig fromRegistry = readFromRegistry(AiPurpose.AUDIT_LLM);
        if (fromRegistry != null) {
            return fromRegistry;
        }
        return readSharedLegacy();
    }

    /**
     * 聊天（chat/stream-chat）SHARED 读路径（chat-batch-quota-priority §7 方案 C）：
     * CHAT_LLM 专用绑定优先——把交互流量指到独立通道（端点+密钥+模型），与批量审计隔离；
     * 未绑定时回落既有链：RAG_LLM 绑定完整配置（跨 Provider）→ AUDIT_LLM → 旧中性键，
     * 行为与历史版本零变化（未配置零感知）。
     */
    public SharedModelConfig readSharedForChat() {
        SharedModelConfig chat = readFromRegistry(AiPurpose.CHAT_LLM);
        if (chat != null) {
            return chat;
        }
        SharedModelConfig rag = readFromRegistry(AiPurpose.RAG_LLM);
        if (rag != null) {
            return rag;
        }
        return readSharedForSkill();
    }

    /** 注册表路径：绑定可解析时映射为共享视图；不可解析（未迁移/未绑定）返回 null 走旧键。 */
    private SharedModelConfig readFromRegistry(AiPurpose purpose) {
        if (aiModelRouter == null) {
            return null;
        }
        AiModelRouter.Resolution resolution = aiModelRouter.resolveQuietly(purpose);
        if (resolution == null) {
            return null;
        }
        return viewFromResolution(resolution);
    }

    private static SharedModelConfig viewFromResolution(AiModelRouter.Resolution resolution) {
        SharedModelConfig view = new SharedModelConfig();
        view.setSource(SharedModelConfig.SOURCE_SHARED);
        view.setProviderId(AiModelRouter.providerIdOf(resolution.getEntry()));
        view.setProviderAlias(resolution.getEntry().getProviderAlias() != null
                ? resolution.getEntry().getProviderAlias() : "");
        view.setProtocol(resolution.getProtocol());
        view.setEndpoint(resolution.getEntry().getEndpoint());
        view.setApiKeyConfigured(resolution.isApiKeyConfigured());
        view.setApiKey(resolution.getApiKey() != null ? resolution.getApiKey() : "");
        view.setModel(resolution.getBinding().getModelName());
        view.setModelNameSource(SharedModelConfig.MODEL_SOURCE_LLM_AUDIT_MODEL);
        view.setProviderBinding(AiModelRouter.providerBindingOf(resolution.getEntry()));
        return view;
    }

    /**
     * 按模型名反查注册表用途绑定（快照跨供应商保护）：请求级快照模型不属于共享底座时，
     * 以绑定模型名定位它真正归属的条目（端点+密钥+协议整体切换），避免"只换模型名、端点不变"
     * 的跨供应商错配（如 deepseek 模型名打到智谱端点 → 400 模型不存在）。
     * 查找顺序 AUDIT_LLM → RAG_LLM → CHAT_LLM，命中即返回；未命中返回 null（调用方回落原行为）。
     */
    public SharedModelConfig findBindingByModelName(String modelName) {
        if (aiModelRouter == null || !StringUtils.hasText(modelName)) {
            return null;
        }
        String target = modelName.trim();
        for (AiPurpose purpose : SNAPSHOT_MODEL_LOOKUP_PURPOSES) {
            AiModelRouter.Resolution resolution = aiModelRouter.resolveQuietly(purpose);
            if (resolution == null || resolution.getBinding() == null) {
                continue;
            }
            String bound = resolution.getBinding().getModelName();
            if (target.equals(bound == null ? null : bound.trim())) {
                return viewFromResolution(resolution);
            }
        }
        return null;
    }

    /** 旧中性键读路径（迁移前/回滚期；含密文解密与 §6.1/§6.2 补齐）。 */
    private SharedModelConfig readSharedLegacy() {
        SharedModelConfig view = new SharedModelConfig();
        view.setSource(SharedModelConfig.SOURCE_SHARED);
        view.setProviderAlias(read(KEY_ALIAS, "").trim());
        String providerIdStored = read(KEY_PROVIDER_ID, "").trim();
        String protocolText = read(KEY_PROTOCOL, "").trim();
        String endpoint = read(KEY_ENDPOINT, "").trim();
        // 兼容未迁移/半迁移：以别名重新匹配（含 §6.2 分流）补齐 providerId/协议/默认端点
        ProviderMatch match = matchWithEndpoint(
                StringUtils.hasText(view.getProviderAlias()) ? view.getProviderAlias() : providerIdStored, endpoint);
        String providerId = StringUtils.hasText(providerIdStored)
                ? providerIdStored : (match != null ? match.providerId : "");
        view.setProviderId(providerId);
        if (!protocolText.isEmpty()) {
            view.setProtocol(LlmProtocol.parse(protocolText, null));
        } else if (match != null) {
            view.setProtocol(match.protocol);
        }
        if (StringUtils.hasText(endpoint)) {
            view.setEndpoint(endpoint);
        } else if (match != null) {
            view.setEndpoint(match.defaultEndpoint != null ? match.defaultEndpoint : "");
        }
        String encrypted = read(KEY_API_KEY_ENC, "").trim();
        view.setApiKeyConfigured(StringUtils.hasText(encrypted));
        if (view.isApiKeyConfigured()) {
            try {
                view.setApiKey(secretCipher.decrypt(encrypted));
                if (!StringUtils.hasText(view.getApiKey())) {
                    view.setApiKey("");
                }
            } catch (Exception e) {
                log.warn("共享模型配置 API Key 解密失败: {}", e.getMessage());
                view.setApiKey("");
            }
        }
        view.setModel(firstNonBlank(read(KEY_AUDIT_MODEL, ""), read(LEGACY_KEY_CUSTOM_MODEL, "")).trim());
        if (StringUtils.hasText(providerId)) {
            view.setProviderBinding(providerBinding(providerId, view.getEndpoint()));
        }
        return view;
    }

    public String readAuditModel() {
        if (aiModelRouter != null) {
            String bound = aiModelRouter.resolveQuietly(AiPurpose.AUDIT_LLM) != null
                    ? aiModelRouter.resolveQuietly(AiPurpose.AUDIT_LLM).getBinding().getModelName() : null;
            if (StringUtils.hasText(bound)) {
                return bound.trim();
            }
        }
        return read(KEY_AUDIT_MODEL, "").trim();
    }

    public boolean sharedKeysPresent() {
        if (aiModelRouter != null && aiModelRouter.resolveQuietly(AiPurpose.AUDIT_LLM) != null) {
            return true;
        }
        return StringUtils.hasText(read(KEY_PROVIDER_ID, ""))
                || StringUtils.hasText(read(KEY_ENDPOINT, ""))
                || StringUtils.hasText(read(KEY_API_KEY_ENC, ""))
                || StringUtils.hasText(read(KEY_AUDIT_MODEL, ""));
    }

    private static String normalizeProvider(String provider) {
        if (provider == null || provider.trim().isEmpty()) {
            return null;
        }
        return provider.trim().toLowerCase(Locale.ROOT);
    }

    private static String providerTail(String normalized) {
        // langgenius/tongyi/tongyi → tongyi；langgenius/zhipuai/zhipuai → zhipuai
        String value = normalized;
        if (value.startsWith("langgenius/")) {
            value = value.substring("langgenius/".length());
        }
        int slash = value.lastIndexOf('/');
        return slash >= 0 ? value.substring(slash + 1) : value;
    }

    private String read(String key, String defaultVal) {
        EnvVariable ev = envRepo.findByVarName(key).orElse(null);
        if (ev != null && ev.isEnabled() && StringUtils.hasText(ev.getVarValue())) {
            return ev.getVarValue();
        }
        return defaultVal;
    }

    /** 条件写入：overwrite=false 时已有非空不覆盖；空值仅在 overwrite 时用于清除陈旧状态。 */
    private void write(String key, String value, boolean overwrite) {
        String trimmed = value == null ? "" : value.trim();
        if (!overwrite && !StringUtils.hasText(trimmed)) {
            return;
        }
        if (!overwrite && StringUtils.hasText(read(key, ""))) {
            return;
        }
        if (StringUtils.hasText(trimmed) || overwrite) {
            EnvVariable ev = envRepo.findByVarName(key).orElse(new EnvVariable());
            ev.setVarName(key);
            ev.setVarValue(trimmed);
            ev.setVarType("STRING");
            ev.setEnabled(true);
            if (ev.getVarDescription() == null || ev.getVarDescription().isEmpty()) {
                ev.setVarDescription("技能引擎共享模型配置");
            }
            envRepo.save(ev);
        }
    }

    private static String firstNonBlank(String... values) {
        for (String value : values) {
            if (value != null && !value.trim().isEmpty()) {
                return value;
            }
        }
        return "";
    }
}
