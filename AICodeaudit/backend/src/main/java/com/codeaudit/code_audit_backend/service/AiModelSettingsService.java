package com.codeaudit.code_audit_backend.service;

import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResultMaps;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.audit.ai.engine.AiModelConfigSyncStateService;
import com.codeaudit.code_audit_backend.audit.ai.engine.SharedModelConfig;
import com.codeaudit.code_audit_backend.audit.ai.engine.SharedModelConfigResolver;
import com.codeaudit.code_audit_backend.audit.ai.engine.SharedModelConfigStore;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker;
import com.codeaudit.code_audit_backend.config.DifyEnvDefaults;
import com.codeaudit.code_audit_backend.dto.AiModelSettingsDTO;
import com.codeaudit.code_audit_backend.dto.AiModelSettingsUpdateDTO;
import com.codeaudit.code_audit_backend.entity.EnvVariable;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import com.codeaudit.code_audit_backend.service.aiprovider.AiModelRouter;
import com.codeaudit.code_audit_backend.service.aiprovider.AiModelRegistryCompatService;
import com.codeaudit.code_audit_backend.service.aiprovider.AiPurpose;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;
import org.springframework.web.multipart.MultipartFile;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 系统设置中的 AI 模型配置：保存 Provider API Key / Endpoint，双写共享键供 NativeAgent 直连。
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class AiModelSettingsService {

    static final String KEY_DIFY_API_URL = "DIFY_API_URL";
    static final String KEY_DIFY_EMAIL = "Dify_Email";
    static final String KEY_DIFY_PASSWORD = "Dify_Password";
    static final String KEY_MODEL_API_KEY = "DIFY_MODEL_API_KEY";
    static final String KEY_MODEL_PROVIDER = "DIFY_MODEL_PROVIDER";
    static final String KEY_MODEL_ENDPOINT = "DIFY_MODEL_ENDPOINT";
    static final String KEY_CUSTOM_MODEL_NAME = "DIFY_CUSTOM_MODEL_NAME";
    static final String KEY_MODEL_TYPE = "DIFY_MODEL_TYPE";
    static final String KEY_MODEL_MODE = "DIFY_MODEL_MODE";
    static final String KEY_LLM_RAG = "DIFY_LLM_MODEL_RAG";
    static final String KEY_LLM_AUDIT = "DIFY_LLM_MODEL_AUDIT";
    static final String KEY_EMBED_MODEL = "DIFY_EMBEDDING_MODEL";
    static final String KEY_EMBED_PROVIDER = "DIFY_EMBEDDING_PROVIDER";

    static final String DEFAULT_PROVIDER = "openai_api_compatible";
    static final String DEFAULT_MODEL_TYPE = "llm";
    static final String DEFAULT_MODE = "chat";

    private final EnvVariableRepository envRepo;
    private final Environment environment;
    private final SharedModelConfigStore sharedModelConfigStore;
    private final AiModelConfigSyncStateService syncStateService;
    private final SharedModelConfigResolver sharedModelConfigResolver;
    private final SkillEngineInvoker skillEngineInvoker;
    private final AiModelRegistryCompatService registryCompat;
    private final AiModelRouter aiModelRouter;

    private volatile String cachedConsoleToken;
    private volatile long cachedConsoleTokenExpireAt;
    private volatile String cachedConsoleCookieHeader;

    public AiModelSettingsDTO getSettings() {
        AiModelSettingsDTO dto = new AiModelSettingsDTO();
        String apiUrl = readDifyApiUrl();
        String baseUrl = extractBase(apiUrl);
        dto.setDifyApiUrl(apiUrl);
        dto.setDifyBaseUrl(baseUrl);
        dto.setConsoleEmail(read(KEY_DIFY_EMAIL, read("DIFY_EMAIL", "")));
        dto.setConsolePasswordConfigured(StringUtils.hasText(read(KEY_DIFY_PASSWORD, read("DIFY_PASSWORD", ""))));
        if (registryCompat.registryActive()) {
            // 注册表读聚合（T3）：模型四元组与模型选择来自条目 + 用途绑定
            AiModelRouter.Resolution audit = aiModelRouter.resolveQuietly(AiPurpose.AUDIT_LLM);
            if (audit != null) {
                dto.setProvider(StringUtils.hasText(audit.getEntry().getProviderAlias())
                        ? audit.getEntry().getProviderAlias() : audit.getProtocol().name());
                dto.setModelEndpoint(audit.getEntry().getEndpoint());
                dto.setModelApiKeyConfigured(audit.isApiKeyConfigured());
                dto.setCustomModelName(audit.getBinding().getModelName());
                dto.setLlmModelAudit(audit.getBinding().getModelName());
            }
            dto.setLlmModelRag(registryCompat.boundModelOrEnv(AiPurpose.RAG_LLM, KEY_LLM_RAG));
            dto.setEmbeddingModel(registryCompat.boundModelOrEnv(AiPurpose.RAG_EMBEDDING, KEY_EMBED_MODEL));
            AiModelRouter.Resolution embed = aiModelRouter.resolveQuietly(AiPurpose.RAG_EMBEDDING);
            dto.setEmbeddingProvider(embed != null && StringUtils.hasText(embed.getEntry().getProviderAlias())
                    ? embed.getEntry().getProviderAlias() : read(KEY_EMBED_PROVIDER, ""));
            dto.setModelType(read(KEY_MODEL_TYPE, DEFAULT_MODEL_TYPE));
            dto.setMode(read(KEY_MODEL_MODE, DEFAULT_MODE));
        } else {
            dto.setProvider(read(KEY_MODEL_PROVIDER, DEFAULT_PROVIDER));
            dto.setModelEndpoint(read(KEY_MODEL_ENDPOINT, ""));
            dto.setModelApiKeyConfigured(StringUtils.hasText(read(KEY_MODEL_API_KEY, ""))
                    || StringUtils.hasText(read(SharedModelConfigStore.KEY_API_KEY_ENC, "")));
            dto.setCustomModelName(read(KEY_CUSTOM_MODEL_NAME, ""));
            dto.setModelType(read(KEY_MODEL_TYPE, DEFAULT_MODEL_TYPE));
            dto.setMode(read(KEY_MODEL_MODE, DEFAULT_MODE));
            dto.setLlmModelRag(read(KEY_LLM_RAG, ""));
            dto.setLlmModelAudit(read(KEY_LLM_AUDIT, ""));
            dto.setEmbeddingModel(read(KEY_EMBED_MODEL, ""));
            dto.setEmbeddingProvider(read(KEY_EMBED_PROVIDER, ""));
        }
        dto.setConfigured(isConfigured(dto));
        return dto;
    }

    public Map<String, Object> getConsolePasswordForDisplay() {
        Map<String, Object> result = new LinkedHashMap<>();
        String password = read(KEY_DIFY_PASSWORD, read("DIFY_PASSWORD", ""));
        result.put("configured", StringUtils.hasText(password));
        result.put("password", StringUtils.hasText(password) ? password : "");
        return result;
    }

    @Transactional
    public Map<String, Object> updateSettings(AiModelSettingsUpdateDTO update) {
        if (update == null) {
            throw new IllegalArgumentException("请求体不能为空");
        }

        // DIFY_API_URL 由安装配置提供，模型配置页不再允许覆盖部署地址。
        if (update.getConsoleEmail() != null) {
            write(KEY_DIFY_EMAIL, update.getConsoleEmail().trim(), "Dify Console 登录邮箱");
        }
        if (StringUtils.hasText(update.getConsolePassword())) {
            write(KEY_DIFY_PASSWORD, update.getConsolePassword().trim(), "Dify Console 登录密码");
            invalidateConsoleAuthCache();
        }

        // 写转发（T3，ADR-3）：注册表激活时模型字段转发为「更新条目 + 用途绑定」，不双写旧键
        boolean forwarded = registryCompat.forwardProviderSettings(
                update.getProvider(), update.getModelEndpoint(),
                update.getModelApiKey(), update.getCustomModelName());
        if (forwarded) {
            registryCompat.writeModelSelection(
                    firstNonBlank(update.getLlmModelAudit(), update.getCustomModelName()),
                    update.getLlmModelRag(), update.getEmbeddingModel());
        } else {
            if (update.getProvider() != null) {
                write(KEY_MODEL_PROVIDER, firstNonBlank(update.getProvider(), DEFAULT_PROVIDER), "Dify 模型 Provider");
            }
            if (update.getModelEndpoint() != null) {
                write(KEY_MODEL_ENDPOINT, normalizeEndpoint(update.getModelEndpoint()), "模型服务 API Endpoint");
            }
            if (StringUtils.hasText(update.getModelApiKey())) {
                write(KEY_MODEL_API_KEY, update.getModelApiKey().trim(), "模型 Provider API Key");
            }
            if (update.getCustomModelName() != null) {
                write(KEY_CUSTOM_MODEL_NAME, update.getCustomModelName().trim(), "自定义模型名称");
            }
            if (update.getLlmModelRag() != null) {
                write(KEY_LLM_RAG, update.getLlmModelRag().trim(), "RAG生成模型");
            }
            if (update.getLlmModelAudit() != null) {
                write(KEY_LLM_AUDIT, update.getLlmModelAudit().trim(), "代码审计模型");
            }
            if (update.getEmbeddingModel() != null) {
                write(KEY_EMBED_MODEL, update.getEmbeddingModel().trim(), "嵌入模型名称");
            }
            if (update.getEmbeddingProvider() != null) {
                write(KEY_EMBED_PROVIDER, update.getEmbeddingProvider().trim(), "嵌入模型提供商");
            }
        }
        if (update.getModelType() != null) {
            write(KEY_MODEL_TYPE, normalizeModelType(update.getModelType()), "模型类型 llm/text-embedding");
        }
        if (update.getMode() != null) {
            write(KEY_MODEL_MODE, firstNonBlank(update.getMode(), DEFAULT_MODE), "兼容 Provider 对话模式");
        }

        // 双写共享中性键：仅注册表未激活时保留（迁移后注册表为权威，ADR-3）
        if (!forwarded) {
            try {
                sharedModelConfigStore.syncFromDifySettings();
            } catch (Exception e) {
                log.warn("共享模型配置双写失败（不影响 Dify 配置保存）: {}", e.getMessage());
            }
        }

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("success", true);
        result.put("settings", getSettings());

        boolean syncToDify = Boolean.TRUE.equals(update.getSyncToDify());
        if (syncToDify) {
            // §5.3：本地已提交 → 记 PENDING；远程成败落 SYNCED/FAILED（可重试，不回滚本地共享配置）
            String configVersion = String.valueOf(System.currentTimeMillis());
            try {
                syncStateService.markPending(configVersion);
            } catch (Exception ignored) {
                // 状态记录失败不阻塞主流程
            }
            boolean remoteOk = true;
            String remoteError = null;
            try {
                Map<String, Object> providerSync = syncProviderCredentialsToDify();
                result.put("providerSync", providerSync);
                Object providerOkFlag = providerSync.get("success");
                if (Boolean.FALSE.equals(providerOkFlag)) {
                    remoteOk = false;
                    remoteError = String.valueOf(providerSync.get("message"));
                }
                Map<String, Object> defaultSync = syncDefaultModelsToDify(
                        read(KEY_LLM_AUDIT, ""),
                        read(KEY_LLM_RAG, ""),
                        read(KEY_EMBED_MODEL, ""),
                        read(KEY_EMBED_PROVIDER, "")
                );
                result.put("defaultModelSync", defaultSync);
                Object defaultOkFlag = defaultSync.get("success");
                if (remoteOk && Boolean.FALSE.equals(defaultOkFlag)) {
                    remoteOk = false;
                    remoteError = String.valueOf(defaultSync.get("message"));
                }
            } catch (Exception e) {
                remoteOk = false;
                remoteError = e.getMessage();
                log.warn("Dify 远程同步异常（本地配置已保存）: {}", e.getMessage());
            }
            try {
                if (remoteOk) {
                    syncStateService.markSynced(configVersion);
                } else {
                    String sanitized = remoteError != null ? remoteError : "同步失败";
                    syncStateService.markFailed(configVersion, sanitized.length() > 500
                            ? sanitized.substring(0, 500) : sanitized);
                }
            } catch (Exception ignored) {
                // 状态回写失败不阻塞返回
            }
            result.put("difySyncOk", remoteOk);
        } else {
            Map<String, Object> skipped = new LinkedHashMap<>();
            skipped.put("attempted", false);
            skipped.put("reason", "Dify 已拆除，仅保存本地凭据");
            result.put("providerSync", skipped);
            result.put("defaultModelSync", skipped);
            result.put("difySyncOk", false);
        }
        return result;
    }

    public Map<String, Object> testConnection() {
        Map<String, Object> result = new LinkedHashMap<>();
        if (!registryCompat.shouldSkipLegacyDualWrite()) {
            try {
                sharedModelConfigStore.syncFromDifySettings();
            } catch (Exception e) {
                log.warn("测试连接前双写共享配置失败: {}", e.getMessage());
            }
        }
        SharedModelConfig resolved = sharedModelConfigResolver.resolve(null);
        if (resolved == null || !resolved.isOk()) {
            String msg = resolved != null && StringUtils.hasText(resolved.getMessage())
                    ? resolved.getMessage()
                    : "自建 Agent 未就绪：请填写 Provider、Endpoint、API Key 与审计模型";
            ErrorResultMaps.markFailed(result, ErrorCode.BAD_REQUEST, msg);
            return result;
        }
        SkillEngineInvoker.EngineStreamOutcome ping = skillEngineInvoker.testConnection(resolved);
        if (ping != null && ping.getError() == null) {
            result.put("success", true);
            result.put("message", "直连模型成功（" + firstNonBlank(resolved.getModel(), resolved.getProtocol() != null
                    ? resolved.getProtocol().name() : "provider") + "）");
            result.put("endpoint", resolved.getEndpoint());
            result.put("model", resolved.getModel());
            return result;
        }
        String err = ping != null ? ping.getError() : "探测无响应";
        ErrorResultMaps.markFailed(result, ErrorCode.BAD_REQUEST, err);
        result.put("endpoint", resolved.getEndpoint());
        result.put("model", resolved.getModel());
        return result;
    }

    /**
     * 将本地保存的 Provider API Key / Endpoint 写入 Dify，并返回同步结果。
     */
    /** @deprecated Dify 已拆除：随「模型与密钥」收敛（ADR-3）退役，仅保留兼容期调用。 */
    @Deprecated
    public Map<String, Object> syncProviderCredentialsToDify() {
        Map<String, Object> result = new LinkedHashMap<>();
        String apiUrl = readDifyApiUrl();
        String baseUrl = extractBase(apiUrl);
        AuthContext auth = getConsoleAuth(baseUrl);
        if (auth == null) {
            result.put("attempted", false);
            ErrorResultMaps.markFailed(result, ErrorCode.BAD_REQUEST, "未获取到 Dify Console 登录态，跳过 Provider 同步");
            return result;
        }

        String providerInput = read(KEY_MODEL_PROVIDER, DEFAULT_PROVIDER);
        String apiKey = read(KEY_MODEL_API_KEY, "");
        String endpoint = normalizeEndpoint(read(KEY_MODEL_ENDPOINT, ""));
        String modelName = read(KEY_CUSTOM_MODEL_NAME, "");
        String modelType = normalizeModelType(read(KEY_MODEL_TYPE, DEFAULT_MODEL_TYPE));
        String mode = firstNonBlank(read(KEY_MODEL_MODE, DEFAULT_MODE), DEFAULT_MODE);

        if (!StringUtils.hasText(apiKey)) {
            result.put("attempted", false);
            ErrorResultMaps.markFailed(result, ErrorCode.BAD_REQUEST, "未配置模型 API Key，跳过同步");
            return result;
        }

        ProviderResolveResult resolved = resolveProviderId(baseUrl, auth, providerInput);
        String provider = resolved.providerId;
        result.put("attempted", true);
        result.put("providerInput", providerInput);
        result.put("provider", provider);
        result.put("modelType", modelType);
        result.put("baseUrl", baseUrl);
        result.put("availableProviders", resolved.availableProviders);

        if (!StringUtils.hasText(provider)) {
            ErrorResultMaps.markFailed(result, ErrorCode.BAD_REQUEST, buildProviderMissingMessage(providerInput, resolved.availableProviders));
            return result;
        }
        // 若解析到完整插件 ID，回写本地配置，避免下次仍用短名
        if (!provider.equals(providerInput)) {
            write(KEY_MODEL_PROVIDER, provider, "Dify 模型 Provider");
        }

        boolean compatible = isCompatibleProvider(provider);
        if (compatible) {
            if (!StringUtils.hasText(endpoint)) {
                ErrorResultMaps.markFailed(result, ErrorCode.BAD_REQUEST, "OpenAI 兼容 Provider 需要填写 API Endpoint");
                return result;
            }
            if (!StringUtils.hasText(modelName)) {
                ErrorResultMaps.markFailed(result, ErrorCode.BAD_REQUEST, "OpenAI 兼容 Provider 需要填写自定义模型名称");
                return result;
            }
            Map<String, Object> credentials = buildCompatibleCredentials(apiKey, endpoint, modelName, mode, modelType);
            Map<String, Object> sync = syncCompatibleModel(baseUrl, auth, provider, modelName, modelType, credentials);
            result.putAll(sync);
            return result;
        }

        // 各 Provider 字段名不同（openai→openai_api_key，tongyi→dashscope_api_key，deepseek→api_key）
        Map<String, Object> credentials = buildProviderCredentials(baseUrl, auth, provider, apiKey, endpoint);
        result.put("credentialKeys", new ArrayList<>(credentials.keySet()));
        Map<String, Object> sync = syncProviderLevelCredential(baseUrl, auth, provider, credentials);
        result.putAll(sync);
        return result;
    }

    public List<Map<String, String>> listAvailableModels(String type) {
        List<Map<String, String>> result = new ArrayList<>();
        boolean embedding = "embedding".equalsIgnoreCase(type) || "text-embedding".equalsIgnoreCase(type);
        if (embedding) {
            addModelOption(result, read(KEY_EMBED_MODEL, ""), read(KEY_EMBED_PROVIDER, ""));
            return result;
        }
        addModelOption(result, read(KEY_LLM_AUDIT, ""), read(KEY_MODEL_PROVIDER, ""));
        addModelOption(result, read(SharedModelConfigStore.KEY_AUDIT_MODEL, ""), read(KEY_MODEL_PROVIDER, ""));
        addModelOption(result, read(KEY_CUSTOM_MODEL_NAME, ""), read(KEY_MODEL_PROVIDER, ""));
        addModelOption(result, read(KEY_LLM_RAG, ""), read(KEY_MODEL_PROVIDER, ""));
        addModelOption(result, read(SharedModelConfigStore.KEY_RAG_MODEL, ""), read(KEY_MODEL_PROVIDER, ""));
        return result;
    }

    private void addModelOption(List<Map<String, String>> result, String model, String provider) {
        if (!StringUtils.hasText(model)) {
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

    public List<Map<String, Object>> listProviders() {
        List<Map<String, Object>> result = new ArrayList<>();
        String[][] builtins = {
                {"openai_api_compatible", "OpenAI-API-compatible"},
                {"openai", "OpenAI"},
                {"deepseek", "DeepSeek"},
                {"tongyi", "通义千问 / DashScope"},
                {"zhipuai", "智谱 AI"},
                {"moonshot", "Moonshot"},
                {"anthropic", "Anthropic"},
        };
        for (String[] item : builtins) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("provider", item[0]);
            row.put("label", item[1]);
            row.put("status", "active");
            result.add(row);
        }
        return result;
    }

    /** @deprecated Dify 已拆除：随「模型与密钥」收敛（ADR-3）退役，仅保留兼容期调用。 */
    @Deprecated
    public Map<String, Object> listPlugins() {
        String apiUrl = readDifyApiUrl();
        String baseUrl = extractBase(apiUrl);
        AuthContext auth = getConsoleAuth(baseUrl);
        if (auth == null) {
            return difyConsoleAuthMissingResult(baseUrl);
        }
        HttpResult resp = getConsoleRaw(baseUrl + "/console/api/workspaces/current/plugin/list?page=1&page_size=256", auth);
        return buildPluginProxyResult(baseUrl, resp, "plugins");
    }

    /** @deprecated Dify 已拆除：随「模型与密钥」收敛（ADR-3）退役，仅保留兼容期调用。 */
    @Deprecated
    public Map<String, Object> listPluginTasks() {
        String apiUrl = readDifyApiUrl();
        String baseUrl = extractBase(apiUrl);
        AuthContext auth = getConsoleAuth(baseUrl);
        if (auth == null) {
            return difyConsoleAuthMissingResult(baseUrl);
        }
        HttpResult resp = getConsoleRaw(baseUrl + "/console/api/workspaces/current/plugin/tasks?page=1&page_size=50", auth);
        return buildPluginProxyResult(baseUrl, resp, "tasks");
    }

    /** @deprecated Dify 已拆除：随「模型与密钥」收敛（ADR-3）退役，仅保留兼容期调用。 */
    @Deprecated
    public Map<String, Object> installMarketplacePlugins(List<String> pluginUniqueIdentifiers) {
        List<String> identifiers = sanitizePluginIdentifiers(pluginUniqueIdentifiers);
        if (identifiers.isEmpty()) {
            throw new IllegalArgumentException("请填写 Marketplace 插件唯一标识");
        }
        String apiUrl = readDifyApiUrl();
        String baseUrl = extractBase(apiUrl);
        AuthContext auth = getConsoleAuth(baseUrl);
        if (auth == null) {
            return difyConsoleAuthMissingResult(baseUrl);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("plugin_unique_identifiers", identifiers);
        HttpResult resp = postConsoleRaw(baseUrl + "/console/api/workspaces/current/plugin/install/marketplace", auth, body);
        Map<String, Object> result = buildPluginProxyResult(baseUrl, resp, "install");
        result.put("pluginUniqueIdentifiers", identifiers);
        return result;
    }

    /** @deprecated Dify 已拆除：随「模型与密钥」收敛（ADR-3）退役，仅保留兼容期调用。 */
    @Deprecated
    public Map<String, Object> installGithubPlugin(Map<String, Object> request) {
        String pluginUniqueIdentifier = trimObjectString(request == null ? null : request.get("pluginUniqueIdentifier"));
        String repo = trimObjectString(request == null ? null : request.get("repo"));
        String version = trimObjectString(request == null ? null : request.get("version"));
        String packageName = trimObjectString(request == null ? null : request.get("package"));
        if (!StringUtils.hasText(pluginUniqueIdentifier)
                || !StringUtils.hasText(repo)
                || !StringUtils.hasText(version)
                || !StringUtils.hasText(packageName)) {
            throw new IllegalArgumentException("GitHub 安装需要填写 pluginUniqueIdentifier、repo、version 和 package");
        }
        String apiUrl = readDifyApiUrl();
        String baseUrl = extractBase(apiUrl);
        AuthContext auth = getConsoleAuth(baseUrl);
        if (auth == null) {
            return difyConsoleAuthMissingResult(baseUrl);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("plugin_unique_identifier", pluginUniqueIdentifier);
        body.put("repo", repo);
        body.put("version", version);
        body.put("package", packageName);
        HttpResult resp = postConsoleRaw(baseUrl + "/console/api/workspaces/current/plugin/install/github", auth, body);
        return buildPluginProxyResult(baseUrl, resp, "install");
    }

    /** @deprecated Dify 已拆除：随「模型与密钥」收敛（ADR-3）退役，仅保留兼容期调用。 */
    @Deprecated
    public Map<String, Object> installLocalPluginPackage(MultipartFile pkg) {
        if (pkg == null || pkg.isEmpty()) {
            throw new IllegalArgumentException("请选择本地插件包");
        }
        String apiUrl = readDifyApiUrl();
        String baseUrl = extractBase(apiUrl);
        AuthContext auth = getConsoleAuth(baseUrl);
        if (auth == null) {
            return difyConsoleAuthMissingResult(baseUrl);
        }

        String filename = firstNonBlank(pkg.getOriginalFilename(), "plugin.difypkg");
        HttpResult uploadResp;
        try {
            uploadResp = postConsoleMultipart(
                    baseUrl + "/console/api/workspaces/current/plugin/upload/pkg",
                    auth,
                    "pkg",
                    filename,
                    firstNonBlank(pkg.getContentType(), "application/octet-stream"),
                    pkg.getBytes()
            );
        } catch (Exception e) {
            Map<String, Object> result = new LinkedHashMap<>();
            ErrorResultMaps.markFailed(result, ErrorCode.BAD_REQUEST, "读取本地插件包失败：" + e.getMessage());
            result.put("baseUrl", baseUrl);
            return result;
        }

        Map<String, Object> result = buildPluginProxyResult(baseUrl, uploadResp, "upload");
        result.put("filename", filename);
        JSONObject uploadJson = parseJsonQuietly(uploadResp.body);
        String uniqueIdentifier = extractPluginUniqueIdentifier(uploadJson);
        result.put("pluginUniqueIdentifier", uniqueIdentifier);
        if (uploadResp.statusCode < 200 || uploadResp.statusCode >= 300 || !StringUtils.hasText(uniqueIdentifier)) {
            if (!StringUtils.hasText((String) result.get("message"))) {
                result.put("message", "本地插件包上传成功但未返回插件唯一标识");
            }
            return result;
        }

        Map<String, Object> installBody = new LinkedHashMap<>();
        installBody.put("plugin_unique_identifiers", Collections.singletonList(uniqueIdentifier));
        HttpResult installResp = postConsoleRaw(baseUrl + "/console/api/workspaces/current/plugin/install/pkg", auth, installBody);
        Map<String, Object> install = buildPluginProxyResult(baseUrl, installResp, "install");
        result.put("install", install);
        result.put("success", Boolean.TRUE.equals(install.get("success")));
        result.put("message", Boolean.TRUE.equals(install.get("success"))
                ? "本地插件包已提交安装任务"
                : "本地插件包已上传，但提交安装失败：" + install.get("message"));
        return result;
    }

    // ── Dify sync helpers ────────────────────────────────────────────────────

    private Map<String, Object> syncCompatibleModel(String baseUrl, AuthContext auth, String provider,
                                                    String modelName, String modelType,
                                                    Map<String, Object> credentials) {
        Map<String, Object> result = new LinkedHashMap<>();
        String encodedProvider = urlEncodePath(provider);
        String credEndpoint = baseUrl + "/console/api/workspaces/current/model-providers/"
                + encodedProvider + "/models/credentials";

        // 新版 Dify：先查已有模型凭证，有则 PUT（必须带 credential_id），无则 POST 创建
        String existingCredentialId = findModelCredentialId(baseUrl, auth, provider, modelName, modelType);
        result.put("existingCredentialId", existingCredentialId);

        HttpResult syncResp;
        if (StringUtils.hasText(existingCredentialId)) {
            Map<String, Object> updateBody = new LinkedHashMap<>();
            updateBody.put("model", modelName);
            updateBody.put("model_type", modelType);
            updateBody.put("credential_id", existingCredentialId);
            updateBody.put("credentials", credentials);
            updateBody.put("name", "code-audit-" + modelType);
            syncResp = putConsoleRaw(credEndpoint, auth, updateBody);
            result.put("updateCredentialHttp", syncResp.statusCode);
            result.put("updateCredentialResponse", parseJsonQuietly(syncResp.body));
        } else {
            Map<String, Object> createBody = new LinkedHashMap<>();
            createBody.put("model", modelName);
            createBody.put("model_type", modelType);
            createBody.put("credentials", credentials);
            createBody.put("name", "code-audit-" + modelType);
            syncResp = postConsoleRaw(credEndpoint, auth, createBody);
            result.put("createCredentialHttp", syncResp.statusCode);
            result.put("createCredentialResponse", parseJsonQuietly(syncResp.body));

            // 创建失败时再尝试按已有凭证更新（并发/缓存导致漏查）
            if (syncResp.statusCode == 400 || syncResp.statusCode == 409) {
                String retryId = findModelCredentialId(baseUrl, auth, provider, modelName, modelType);
                if (StringUtils.hasText(retryId)) {
                    Map<String, Object> updateBody = new LinkedHashMap<>();
                    updateBody.put("model", modelName);
                    updateBody.put("model_type", modelType);
                    updateBody.put("credential_id", retryId);
                    updateBody.put("credentials", credentials);
                    updateBody.put("name", "code-audit-" + modelType);
                    HttpResult updateResp = putConsoleRaw(credEndpoint, auth, updateBody);
                    result.put("updateCredentialHttp", updateResp.statusCode);
                    result.put("updateCredentialResponse", parseJsonQuietly(updateResp.body));
                    syncResp = updateResp;
                    existingCredentialId = retryId;
                }
            }

            // 仅旧版 Dify（无 credential_id 概念）才允许无 ID 的 PUT
            if ((syncResp.statusCode == 404 || syncResp.statusCode == 405)) {
                Map<String, Object> legacyBody = new LinkedHashMap<>();
                legacyBody.put("model", modelName);
                legacyBody.put("model_type", modelType);
                legacyBody.put("credentials", credentials);
                legacyBody.put("config_from", "custom-model");
                HttpResult legacy = putConsoleRaw(credEndpoint, auth, legacyBody);
                result.put("legacyCredentialHttp", legacy.statusCode);
                result.put("legacyCredentialResponse", parseJsonQuietly(legacy.body));
                syncResp = legacy;
            }
        }

        boolean credOk = syncResp.statusCode >= 200 && syncResp.statusCode < 300;
        String credentialId = firstNonBlank(extractCredentialId(syncResp.body), existingCredentialId);

        // 创建成功但响应无 ID 时，再查一次
        if (credOk && !StringUtils.hasText(credentialId)) {
            credentialId = findModelCredentialId(baseUrl, auth, provider, modelName, modelType);
        }

        if (credOk && StringUtils.hasText(credentialId)) {
            String modelEndpoint = baseUrl + "/console/api/workspaces/current/model-providers/"
                    + encodedProvider + "/models";
            Map<String, Object> registerBody = new LinkedHashMap<>();
            registerBody.put("model", modelName);
            registerBody.put("model_type", modelType);
            registerBody.put("config_from", "custom-model");
            registerBody.put("credential_id", credentialId);
            HttpResult register = postConsoleRaw(modelEndpoint, auth, registerBody);
            result.put("registerModelHttp", register.statusCode);
            result.put("registerModelResponse", parseJsonQuietly(register.body));
        }

        // 切换为 custom provider
        postConsoleRaw(
                baseUrl + "/console/api/workspaces/current/model-providers/" + encodedProvider + "/preferred-provider-type",
                auth,
                Collections.<String, Object>singletonMap("preferred_provider_type", "custom")
        );

        result.put("success", credOk);
        result.put("message", credOk
                ? "已将模型凭证同步到 Dify（" + provider + " / " + modelName + "）"
                : "同步到 Dify 失败：HTTP " + syncResp.statusCode + " " + abbreviate(syncResp.body, 200));
        result.put("credentialId", credentialId);
        return result;
    }

    private Map<String, Object> syncProviderLevelCredential(String baseUrl, AuthContext auth,
                                                            String provider, Map<String, Object> credentials) {
        Map<String, Object> result = new LinkedHashMap<>();
        String encodedProvider = urlEncodePath(provider);
        String endpoint = baseUrl + "/console/api/workspaces/current/model-providers/"
                + encodedProvider + "/credentials";

        // 新版 Dify PUT 必须带 credential_id；优先从 Provider 列表读取已有凭证
        String credentialId = findProviderCredentialId(baseUrl, auth, provider);
        result.put("existingCredentialId", credentialId);

        HttpResult syncResp;
        if (StringUtils.hasText(credentialId)) {
            Map<String, Object> updateBody = new LinkedHashMap<>();
            updateBody.put("credential_id", credentialId);
            updateBody.put("credentials", credentials);
            updateBody.put("name", "code-audit-provider");
            syncResp = putConsoleRaw(endpoint, auth, updateBody);
            result.put("updateCredentialHttp", syncResp.statusCode);
            result.put("updateCredentialResponse", parseJsonQuietly(syncResp.body));
        } else {
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("credentials", credentials);
            body.put("name", "code-audit-provider");
            syncResp = postConsoleRaw(endpoint, auth, body);
            result.put("createCredentialHttp", syncResp.statusCode);
            result.put("createCredentialResponse", parseJsonQuietly(syncResp.body));

            // 创建冲突时再查 ID 并更新；绝不发起无 credential_id 的 PUT（新版会 400）
            if (syncResp.statusCode == 400 || syncResp.statusCode == 409) {
                credentialId = findProviderCredentialId(baseUrl, auth, provider);
                if (StringUtils.hasText(credentialId)) {
                    Map<String, Object> updateBody = new LinkedHashMap<>();
                    updateBody.put("credential_id", credentialId);
                    updateBody.put("credentials", credentials);
                    updateBody.put("name", "code-audit-provider");
                    HttpResult updateResp = putConsoleRaw(endpoint, auth, updateBody);
                    result.put("updateCredentialHttp", updateResp.statusCode);
                    result.put("updateCredentialResponse", parseJsonQuietly(updateResp.body));
                    syncResp = updateResp;
                } else if (looksLikeMissingCredentialId(syncResp.body)) {
                    result.put("hint", "新版 Dify 更新凭证必须提供 credential_id，但未能从 Provider 列表解析到已有凭证。"
                            + "请在 Dify 控制台手动配置该 Provider，或删除旧凭证后重试同步。");
                }
            }
        }

        postConsoleRaw(
                baseUrl + "/console/api/workspaces/current/model-providers/" + encodedProvider + "/preferred-provider-type",
                auth,
                Collections.<String, Object>singletonMap("preferred_provider_type", "custom")
        );

        boolean ok = syncResp.statusCode >= 200 && syncResp.statusCode < 300;
        result.put("success", ok);
        result.put("message", ok
                ? "已将 Provider 凭证同步到 Dify（" + provider + "）"
                : "同步到 Dify 失败：HTTP " + syncResp.statusCode + " " + abbreviate(syncResp.body, 200)
                + (result.get("hint") != null ? "；" + result.get("hint") : ""));
        result.put("credentialId", credentialId);
        return result;
    }

    /**
     * 从 model-providers 列表读取 Provider 级 current_credential_id / available_credentials。
     * GET /credentials 在新版 Dify 只返回凭证内容，不含 ID。
     */
    private String findProviderCredentialId(String baseUrl, AuthContext auth, String provider) {
        if (!StringUtils.hasText(provider)) {
            return "";
        }
        JSONObject resp = getConsoleJson(baseUrl + "/console/api/workspaces/current/model-providers", auth);
        if (resp == null) {
            return "";
        }
        JSONArray data = resp.getJSONArray("data");
        if (data == null) {
            return "";
        }
        String target = normalizeProviderKey(provider);
        for (int i = 0; i < data.size(); i++) {
            JSONObject item = data.getJSONObject(i);
            if (item == null) {
                continue;
            }
            String p = firstNonBlank(item.getString("provider"), item.getString("provider_name"));
            if (!StringUtils.hasText(p) || !normalizeProviderKey(p).equals(target)) {
                continue;
            }
            JSONObject custom = item.getJSONObject("custom_configuration");
            if (custom == null) {
                return "";
            }
            String id = firstNonBlank(
                    custom.getString("current_credential_id"),
                    custom.getString("credential_id")
            );
            if (StringUtils.hasText(id)) {
                return id.trim();
            }
            JSONArray available = custom.getJSONArray("available_credentials");
            if (available != null) {
                for (int j = 0; j < available.size(); j++) {
                    JSONObject cred = available.getJSONObject(j);
                    if (cred == null) {
                        continue;
                    }
                    id = firstNonBlank(cred.getString("credential_id"), cred.getString("id"));
                    if (StringUtils.hasText(id)) {
                        return id.trim();
                    }
                }
            }
            return "";
        }
        return "";
    }

    /**
     * 查询模型级凭证 ID：GET .../models/credentials?model=&model_type=
     */
    private String findModelCredentialId(String baseUrl, AuthContext auth, String provider,
                                         String modelName, String modelType) {
        if (!StringUtils.hasText(provider) || !StringUtils.hasText(modelName)) {
            return "";
        }
        try {
            String encodedProvider = urlEncodePath(provider);
            String q = "?model=" + URLEncoder.encode(modelName, "UTF-8")
                    + "&model_type=" + URLEncoder.encode(normalizeModelType(modelType), "UTF-8")
                    + "&config_from=custom-model";
            JSONObject resp = getConsoleJson(
                    baseUrl + "/console/api/workspaces/current/model-providers/"
                            + encodedProvider + "/models/credentials" + q,
                    auth);
            if (resp == null) {
                return "";
            }
            String id = firstNonBlank(
                    resp.getString("current_credential_id"),
                    resp.getString("credential_id")
            );
            if (StringUtils.hasText(id)) {
                return id.trim();
            }
            JSONArray available = resp.getJSONArray("available_credentials");
            if (available != null) {
                for (int i = 0; i < available.size(); i++) {
                    JSONObject cred = available.getJSONObject(i);
                    if (cred == null) {
                        continue;
                    }
                    id = firstNonBlank(cred.getString("credential_id"), cred.getString("id"));
                    if (StringUtils.hasText(id)) {
                        return id.trim();
                    }
                }
            }
        } catch (Exception e) {
            log.debug("查询模型凭证 ID 失败 provider={} model={} err={}", provider, modelName, e.getMessage());
        }
        return "";
    }

    private Map<String, Object> syncDefaultModelsToDify(String llmAudit, String llmRag,
                                                        String embeddingModel, String embeddingProvider) {
        Map<String, Object> result = new LinkedHashMap<>();
        String apiUrl = readDifyApiUrl();
        String baseUrl = extractBase(apiUrl);
        AuthContext consoleAuth = getConsoleAuth(baseUrl);
        if (consoleAuth == null) {
            result.put("attempted", false);
            result.put("message", "未获取到 Dify Console 登录态，跳过默认模型同步");
            return result;
        }

        List<Map<String, Object>> modelSettings = new ArrayList<>();
        String configuredProvider = read(KEY_MODEL_PROVIDER, DEFAULT_PROVIDER);

        String llmModel = firstNonBlank(llmAudit, llmRag);
        if (StringUtils.hasText(llmModel)) {
            String llmProvider = resolveProviderByModel("llm", llmModel, consoleAuth, baseUrl);
            if (!StringUtils.hasText(llmProvider)) {
                llmProvider = configuredProvider;
            }
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("model_type", "llm");
            item.put("model", llmModel.trim());
            item.put("provider", llmProvider);
            modelSettings.add(item);
        }

        if (StringUtils.hasText(embeddingModel)) {
            String provider = StringUtils.hasText(embeddingProvider) ? embeddingProvider.trim()
                    : resolveProviderByModel("embedding", embeddingModel, consoleAuth, baseUrl);
            if (!StringUtils.hasText(provider)) {
                provider = configuredProvider;
            }
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("model_type", "text-embedding");
            item.put("model", embeddingModel.trim());
            item.put("provider", provider);
            modelSettings.add(item);
        }

        if (modelSettings.isEmpty()) {
            result.put("attempted", false);
            result.put("message", "未选择默认模型，跳过同步");
            return result;
        }

        JSONObject resp = postConsoleJson(baseUrl + "/console/api/workspaces/current/default-model",
                consoleAuth, Collections.<String, Object>singletonMap("model_settings", modelSettings));
        boolean success = resp != null && "success".equalsIgnoreCase(resp.getString("result"));
        result.put("attempted", true);
        result.put("success", success);
        result.put("modelSettings", modelSettings);
        result.put("response", resp);
        if (!success) {
            result.put("message", "Dify default-model 接口无响应或失败");
        }
        return result;
    }

    private Map<String, Object> buildCompatibleCredentials(String apiKey, String endpoint,
                                                           String modelName, String mode, String modelType) {
        Map<String, Object> credentials = new LinkedHashMap<>();
        credentials.put("api_key", apiKey);
        credentials.put("endpoint_url", endpoint);
        credentials.put("endpoint_model_name", modelName);
        credentials.put("mode", "text-embedding".equals(modelType) ? "completion" : mode);
        credentials.put("context_size", "8192");
        credentials.put("max_tokens_to_sample", "4096");
        credentials.put("display_name", modelName);
        return credentials;
    }

    /**
     * 按 Dify Provider 的 provider_credential_schema 组装凭证字段。
     * 不同插件变量名不同：openai_api_key / dashscope_api_key / api_key 等。
     */
    private Map<String, Object> buildProviderCredentials(String baseUrl, AuthContext auth, String provider,
                                                         String apiKey, String endpoint) {
        Map<String, Object> credentials = new LinkedHashMap<>();
        List<JSONObject> schemas = loadProviderCredentialSchemas(baseUrl, auth, provider);

        String apiKeyVar = null;
        String endpointVar = null;
        if (schemas != null) {
            for (JSONObject schema : schemas) {
                if (schema == null) {
                    continue;
                }
                String variable = schema.getString("variable");
                if (!StringUtils.hasText(variable)) {
                    continue;
                }
                String type = firstNonBlank(schema.getString("type"), "");
                String varLower = variable.toLowerCase(Locale.ROOT);
                boolean required = Boolean.TRUE.equals(schema.getBoolean("required"));

                if (apiKeyVar == null && isApiKeyVariable(varLower, type)) {
                    apiKeyVar = variable;
                }
                if (endpointVar == null && isEndpointVariable(varLower, type)) {
                    endpointVar = variable;
                }
                // 带默认值的必填非密钥字段（如 tongyi 的 use_international_endpoint）
                if (required && !"secret-input".equalsIgnoreCase(type)
                        && !isApiKeyVariable(varLower, type)
                        && !isEndpointVariable(varLower, type)
                        && schema.get("default") != null
                        && !credentials.containsKey(variable)) {
                    credentials.put(variable, String.valueOf(schema.get("default")));
                }
            }
        }

        // schema 未解析到时，按 Provider 尾段做已知别名兜底
        if (!StringUtils.hasText(apiKeyVar) || !StringUtils.hasText(endpointVar)) {
            String[] aliases = knownCredentialAliases(provider);
            if (!StringUtils.hasText(apiKeyVar)) {
                apiKeyVar = aliases[0];
            }
            if (!StringUtils.hasText(endpointVar) && StringUtils.hasText(aliases[1])) {
                endpointVar = aliases[1];
            }
        }

        credentials.put(apiKeyVar, apiKey);
        // 兼容：部分校验逻辑仍读 api_key
        if (!"api_key".equals(apiKeyVar)) {
            credentials.putIfAbsent("api_key", apiKey);
        }
        if (StringUtils.hasText(endpoint) && StringUtils.hasText(endpointVar)) {
            credentials.put(endpointVar, endpoint);
        }
        return credentials;
    }

    private boolean isApiKeyVariable(String varLower, String type) {
        if ("secret-input".equalsIgnoreCase(type)) {
            return varLower.contains("key") || varLower.contains("token") || varLower.contains("secret");
        }
        return varLower.equals("api_key")
                || varLower.endsWith("_api_key")
                || varLower.endsWith("apikey")
                || varLower.contains("api_key");
    }

    private boolean isEndpointVariable(String varLower, String type) {
        if ("secret-input".equalsIgnoreCase(type)) {
            return false;
        }
        return varLower.contains("api_base")
                || varLower.contains("endpoint")
                || varLower.contains("base_url")
                || varLower.equals("api_url")
                || varLower.equals("server_url");
    }

    /**
     * @return [apiKeyVar, endpointVar]；endpointVar 可为空串表示该 Provider 通常不需要自定义 Endpoint
     */
    private String[] knownCredentialAliases(String provider) {
        String tail = providerTail(normalizeProviderKey(provider));
        switch (tail) {
            case "openai":
                return new String[]{"openai_api_key", "openai_api_base"};
            case "azure_openai":
            case "azure_ai_studio":
                return new String[]{"openai_api_key", "openai_api_base"};
            case "tongyi":
                return new String[]{"dashscope_api_key", ""};
            case "moonshot":
                return new String[]{"api_key", "api_base_url"};
            case "anthropic":
                return new String[]{"anthropic_api_key", "anthropic_api_url"};
            case "deepseek":
                return new String[]{"api_key", "endpoint_url"};
            case "zhipuai":
                return new String[]{"api_key", "base_url"};
            case "minimax":
                return new String[]{"minimax_api_key", "minimax_api_base"};
            case "volcengine_maas":
                return new String[]{"volc_api_key", "api_endpoint_host"};
            case "modelscope":
                return new String[]{"api_key", "endpoint_url"};
            case "lmstudio":
                return new String[]{"api_key", "endpoint_url"};
            default:
                return new String[]{"api_key", "endpoint_url"};
        }
    }

    private List<JSONObject> loadProviderCredentialSchemas(String baseUrl, AuthContext auth, String provider) {
        List<JSONObject> schemas = new ArrayList<>();
        JSONObject item = findProviderItem(baseUrl, auth, provider);
        if (item == null) {
            return schemas;
        }
        JSONObject schemaRoot = item.getJSONObject("provider_credential_schema");
        if (schemaRoot == null) {
            return schemas;
        }
        JSONArray forms = schemaRoot.getJSONArray("credential_form_schemas");
        if (forms == null) {
            return schemas;
        }
        for (int i = 0; i < forms.size(); i++) {
            JSONObject form = forms.getJSONObject(i);
            if (form != null) {
                schemas.add(form);
            }
        }
        return schemas;
    }

    private JSONObject findProviderItem(String baseUrl, AuthContext auth, String provider) {
        if (!StringUtils.hasText(provider)) {
            return null;
        }
        JSONObject resp = getConsoleJson(baseUrl + "/console/api/workspaces/current/model-providers", auth);
        if (resp == null) {
            return null;
        }
        JSONArray data = resp.getJSONArray("data");
        if (data == null) {
            return null;
        }
        String target = normalizeProviderKey(provider);
        for (int i = 0; i < data.size(); i++) {
            JSONObject item = data.getJSONObject(i);
            if (item == null) {
                continue;
            }
            String p = firstNonBlank(item.getString("provider"), item.getString("provider_name"));
            if (StringUtils.hasText(p) && normalizeProviderKey(p).equals(target)) {
                return item;
            }
        }
        return null;
    }

    private boolean isCompatibleProvider(String provider) {
        if (!StringUtils.hasText(provider)) {
            return true;
        }
        String p = provider.toLowerCase(Locale.ROOT);
        return p.contains("openai_api_compatible")
                || p.contains("openai-api-compatible")
                || p.contains("localai")
                || p.contains("ollama");
    }

    /**
     * 将短名（如 openai_api_compatible）解析为 Dify 当前工作区已安装的完整 Provider ID
     *（如 langgenius/openai_api_compatible/openai_api_compatible）。
     */
    private ProviderResolveResult resolveProviderId(String baseUrl, AuthContext auth, String requested) {
        List<String> available = listInstalledProviderIds(baseUrl, auth);
        ProviderResolveResult result = new ProviderResolveResult();
        result.availableProviders = available;
        if (!StringUtils.hasText(requested)) {
            result.providerId = pickPreferredCompatibleProvider(available);
            return result;
        }
        String req = requested.trim();
        // 1) 精确匹配
        for (String p : available) {
            if (req.equals(p)) {
                result.providerId = p;
                return result;
            }
        }
        // 2) 忽略大小写精确匹配
        for (String p : available) {
            if (req.equalsIgnoreCase(p)) {
                result.providerId = p;
                return result;
            }
        }
        // 3) 短名 / 末段匹配：openai_api_compatible ↔ .../openai_api_compatible
        String reqNorm = normalizeProviderKey(req);
        String reqTail = providerTail(reqNorm);
        List<String> candidates = new ArrayList<>();
        for (String p : available) {
            String pNorm = normalizeProviderKey(p);
            String pTail = providerTail(pNorm);
            if (pNorm.equals(reqNorm)
                    || pTail.equals(reqTail)
                    || pNorm.endsWith("/" + reqTail)
                    || pNorm.contains("/" + reqTail + "/")) {
                candidates.add(p);
            }
        }
        if (!candidates.isEmpty()) {
            result.providerId = preferCompatibleThenFirst(candidates, reqTail);
            return result;
        }
        // 4) 请求本身已是完整路径但未安装：不硬猜，返回空让上层提示安装插件
        if (req.contains("/")) {
            result.providerId = "";
            return result;
        }
        // 5) 兼容 Provider 短名：从已安装列表里挑 openai_api_compatible
        if (isCompatibleProvider(req)) {
            result.providerId = pickPreferredCompatibleProvider(available);
            return result;
        }
        result.providerId = "";
        return result;
    }

    private List<String> listInstalledProviderIds(String baseUrl, AuthContext auth) {
        List<String> ids = new ArrayList<>();
        JSONObject resp = getConsoleJson(baseUrl + "/console/api/workspaces/current/model-providers", auth);
        if (resp == null) {
            return ids;
        }
        JSONArray data = resp.getJSONArray("data");
        if (data == null) {
            return ids;
        }
        for (int i = 0; i < data.size(); i++) {
            JSONObject item = data.getJSONObject(i);
            if (item == null) {
                continue;
            }
            String provider = firstNonBlank(item.getString("provider"), item.getString("provider_name"));
            if (StringUtils.hasText(provider)) {
                ids.add(provider.trim());
            }
        }
        return ids;
    }

    private String pickPreferredCompatibleProvider(List<String> available) {
        if (available == null || available.isEmpty()) {
            return "";
        }
        List<String> compatible = new ArrayList<>();
        for (String p : available) {
            if (isCompatibleProvider(p)) {
                compatible.add(p);
            }
        }
        if (compatible.isEmpty()) {
            return "";
        }
        return preferCompatibleThenFirst(compatible, "openai_api_compatible");
    }

    private String preferCompatibleThenFirst(List<String> candidates, String preferredTail) {
        if (candidates == null || candidates.isEmpty()) {
            return "";
        }
        String preferred = preferredTail == null ? "" : preferredTail.toLowerCase(Locale.ROOT);
        for (String c : candidates) {
            if (providerTail(normalizeProviderKey(c)).equals(preferred)) {
                return c;
            }
        }
        for (String c : candidates) {
            if (c.toLowerCase(Locale.ROOT).contains("langgenius") && c.toLowerCase(Locale.ROOT).contains("openai_api_compatible")) {
                return c;
            }
        }
        return candidates.get(0);
    }

    private String normalizeProviderKey(String provider) {
        return provider == null ? "" : provider.trim().toLowerCase(Locale.ROOT).replace('-', '_');
    }

    private String providerTail(String normalizedProvider) {
        if (!StringUtils.hasText(normalizedProvider)) {
            return "";
        }
        int idx = normalizedProvider.lastIndexOf('/');
        return idx >= 0 ? normalizedProvider.substring(idx + 1) : normalizedProvider;
    }

    private String buildProviderMissingMessage(String requested, List<String> available) {
        StringBuilder sb = new StringBuilder();
        sb.append("Dify 中不存在 Provider「").append(requested == null ? "" : requested).append("」。");
        sb.append("新版 Dify 需使用已安装插件的完整 ID（例如 langgenius/openai_api_compatible/openai_api_compatible）。");
        if (available == null || available.isEmpty()) {
            sb.append("当前工作区未返回任何模型供应商，请先在 Dify 插件市场安装「OpenAI-API-compatible」。");
        } else {
            sb.append("当前已安装：");
            int limit = Math.min(available.size(), 8);
            for (int i = 0; i < limit; i++) {
                if (i > 0) {
                    sb.append(", ");
                }
                sb.append(available.get(i));
            }
            if (available.size() > limit) {
                sb.append(" 等 ").append(available.size()).append(" 个");
            }
            sb.append("。请从下拉框选择实际已安装的 Provider，或先安装对应插件。");
        }
        return sb.toString();
    }

    private static class ProviderResolveResult {
        String providerId = "";
        List<String> availableProviders = Collections.emptyList();
    }

    private String resolveProviderByModel(String type, String modelName, AuthContext auth, String baseUrl) {
        if (!StringUtils.hasText(modelName)) {
            return "";
        }
        String expected = modelName.trim();
        String difyType = "embedding".equals(type) ? "text-embedding" : "llm";
        List<String> endpoints = Arrays.asList(
                baseUrl + "/console/api/workspaces/current/models/model-types/" + difyType,
                baseUrl + "/v1/workspaces/current/models/model-types/" + difyType
        );
        for (String endpoint : endpoints) {
            EndpointFetchResult fetchResult = fetchModelsFromEndpoint(endpoint, auth);
            for (Map<String, String> item : fetchResult.models) {
                if (expected.equals(item.get("value"))) {
                    return item.getOrDefault("provider", "");
                }
            }
        }
        return "";
    }

    // ── Auth / HTTP ──────────────────────────────────────────────────────────

    private List<AuthContext> buildAuthCandidates(String baseUrl) {
        List<AuthContext> headers = new ArrayList<>();
        String modelApiKey = read(KEY_MODEL_API_KEY, "");
        if (StringUtils.hasText(modelApiKey)) {
            headers.add(AuthContext.bearer("model_api_key", modelApiKey));
        }
        AuthContext consoleAuth = getConsoleAuth(baseUrl);
        if (consoleAuth != null) {
            headers.add(consoleAuth);
        }
        return headers;
    }

    private AuthContext getConsoleAuth(String baseUrl) {
        long now = System.currentTimeMillis();
        if ((cachedConsoleToken != null || cachedConsoleCookieHeader != null) && now < cachedConsoleTokenExpireAt) {
            return new AuthContext("console_login_cached",
                    cachedConsoleToken != null ? "Bearer " + cachedConsoleToken : null,
                    cachedConsoleCookieHeader,
                    extractCookieToken(cachedConsoleCookieHeader, "csrf_token"));
        }
        synchronized (this) {
            now = System.currentTimeMillis();
            if ((cachedConsoleToken != null || cachedConsoleCookieHeader != null) && now < cachedConsoleTokenExpireAt) {
                return new AuthContext("console_login_cached",
                        cachedConsoleToken != null ? "Bearer " + cachedConsoleToken : null,
                        cachedConsoleCookieHeader,
                        extractCookieToken(cachedConsoleCookieHeader, "csrf_token"));
            }
            String email = read(KEY_DIFY_EMAIL, read("DIFY_EMAIL", "")).trim();
            String username = read("Dify_UserName", read("DIFY_USERNAME", "")).trim();
            if (!StringUtils.hasText(email) && username.contains("@")) {
                email = username;
            }
            String password = read(KEY_DIFY_PASSWORD, read("DIFY_PASSWORD", "")).trim();
            if (!StringUtils.hasText(email) || !StringUtils.hasText(password)) {
                return null;
            }
            LoginAuthResult auth = loginConsoleAndGetAuth(baseUrl, email, password);
            if (auth != null && auth.hasAnyAuth()) {
                cachedConsoleToken = auth.accessToken;
                cachedConsoleCookieHeader = auth.cookieHeader;
                cachedConsoleTokenExpireAt = System.currentTimeMillis() + 45 * 60 * 1000L;
                return new AuthContext("console_login",
                        auth.accessToken != null ? "Bearer " + auth.accessToken : null,
                        auth.cookieHeader,
                        auth.csrfToken);
            }
            return null;
        }
    }

    private void invalidateConsoleAuthCache() {
        synchronized (this) {
            cachedConsoleToken = null;
            cachedConsoleCookieHeader = null;
            cachedConsoleTokenExpireAt = 0L;
        }
    }

    private LoginAuthResult loginConsoleAndGetAuth(String baseUrl, String email, String password) {
        String endpoint = baseUrl + "/console/api/login";
        String encodedPassword = Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8));
        LoginAuthResult token = loginConsoleAndGetTokenOnce(endpoint, email, encodedPassword, true);
        if (token != null && token.hasAnyAuth()) {
            return token;
        }
        return loginConsoleAndGetTokenOnce(endpoint, email, password, false);
    }

    private LoginAuthResult loginConsoleAndGetTokenOnce(String endpoint, String email,
                                                        String passwordValue, boolean encoded) {
        try {
            URL url = new URL(endpoint);
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("POST");
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "application/json");
            conn.setConnectTimeout(5000);
            conn.setReadTimeout(8000);

            Map<String, Object> body = new LinkedHashMap<>();
            body.put("email", email);
            body.put("password", passwordValue);
            body.put("remember_me", false);
            byte[] payload = JSON.toJSONString(body).getBytes(StandardCharsets.UTF_8);
            try (OutputStream os = conn.getOutputStream()) {
                os.write(payload);
            }

            int code = conn.getResponseCode();
            if (code < 200 || code >= 300) {
                log.debug("Dify console 登录失败 HTTP {} passwordEncoded={}", code, encoded);
                return null;
            }
            String raw = readBody(conn.getInputStream());
            JSONObject resp = JSON.parseObject(raw);
            LoginAuthResult result = new LoginAuthResult();
            if (resp != null) {
                result.accessToken = firstNonBlank(
                        resp.getString("access_token"),
                        resp.getString("token"),
                        resp.getJSONObject("data") != null ? resp.getJSONObject("data").getString("access_token") : null,
                        resp.getJSONObject("data") != null ? resp.getJSONObject("data").getString("token") : null
                );
            }
            Map<String, List<String>> headerFields = conn.getHeaderFields();
            List<String> setCookies = new ArrayList<>();
            for (Map.Entry<String, List<String>> entry : headerFields.entrySet()) {
                String k = entry.getKey();
                if (k != null && "set-cookie".equalsIgnoreCase(k) && entry.getValue() != null) {
                    setCookies.addAll(entry.getValue());
                }
            }
            String cookieHeader = buildCookieHeader(setCookies);
            String accessTokenInCookie = extractCookieToken(cookieHeader, "access_token");
            if (!StringUtils.hasText(result.accessToken) && StringUtils.hasText(accessTokenInCookie)) {
                result.accessToken = accessTokenInCookie;
            }
            result.cookieHeader = cookieHeader;
            result.csrfToken = extractCookieToken(cookieHeader, "csrf_token");
            if (result.hasAnyAuth()) {
                return result;
            }
            String authHeader = conn.getHeaderField("Authorization");
            if (authHeader != null && authHeader.toLowerCase(Locale.ROOT).startsWith("bearer ")) {
                result.accessToken = authHeader.substring("bearer ".length()).trim();
                return result;
            }
            return null;
        } catch (Exception e) {
            log.debug("Dify console 登录异常 passwordEncoded={} err={}", encoded, e.getMessage());
            return null;
        }
    }

    private EndpointFetchResult fetchModelsFromEndpoint(String endpoint, AuthContext authContext) {
        List<Map<String, String>> result = new ArrayList<>();
        int statusCode = -1;
        try {
            URL url = new URL(endpoint);
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("GET");
            applyAuth(conn, authContext);
            conn.setConnectTimeout(5000);
            conn.setReadTimeout(8000);
            statusCode = conn.getResponseCode();
            if (statusCode < 200 || statusCode >= 300) {
                return new EndpointFetchResult(result, statusCode);
            }
            String raw = readBody(conn.getInputStream());
            JSONObject resp = JSON.parseObject(raw);
            JSONArray data = resp == null ? null : resp.getJSONArray("data");
            if (data == null) {
                return new EndpointFetchResult(result, statusCode);
            }
            for (int i = 0; i < data.size(); i++) {
                JSONObject providerObj = data.getJSONObject(i);
                String provider = providerObj.getString("provider");
                JSONArray models = providerObj.getJSONArray("models");
                if (models == null) {
                    continue;
                }
                for (int j = 0; j < models.size(); j++) {
                    JSONObject m = models.getJSONObject(j);
                    String status = m.getString("status");
                    if (status != null && !status.isEmpty() && !"active".equalsIgnoreCase(status)) {
                        continue;
                    }
                    String modelName = firstNonBlank(m.getString("model"), m.getString("name"), m.getString("id"));
                    if (!StringUtils.hasText(modelName)) {
                        continue;
                    }
                    Map<String, String> item = new LinkedHashMap<>();
                    item.put("value", modelName);
                    item.put("provider", provider != null ? provider : "");
                    item.put("label", modelName + "  (" + (provider != null ? provider : "unknown") + ")");
                    result.add(item);
                }
            }
        } catch (Exception e) {
            log.debug("请求 Dify 模型端点失败 endpoint={} err={}", endpoint, e.getMessage());
        }
        return new EndpointFetchResult(result, statusCode);
    }

    private JSONObject getConsoleJson(String endpoint, AuthContext auth) {
        try {
            URL url = new URL(endpoint);
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("GET");
            applyAuth(conn, auth);
            conn.setConnectTimeout(5000);
            conn.setReadTimeout(15000);
            int code = conn.getResponseCode();
            String raw = readBody(code >= 200 && code < 300 ? conn.getInputStream() : conn.getErrorStream());
            if (code < 200 || code >= 300) {
                log.warn("Dify console GET 失败 endpoint={} http={} body={}", endpoint, code, abbreviate(raw, 200));
                return raw == null || raw.isEmpty() ? null : JSON.parseObject(raw);
            }
            return raw == null || raw.isEmpty() ? new JSONObject() : JSON.parseObject(raw);
        } catch (Exception e) {
            log.warn("Dify console GET 异常 endpoint={} err={}", endpoint, e.getMessage());
            return null;
        }
    }

    private JSONObject postConsoleJson(String endpoint, AuthContext auth, Map<String, Object> body) {
        HttpResult result = postConsoleRaw(endpoint, auth, body);
        if (result.statusCode < 200 || result.statusCode >= 300) {
            return parseJsonQuietly(result.body);
        }
        JSONObject parsed = parseJsonQuietly(result.body);
        return parsed == null ? new JSONObject() : parsed;
    }

    private HttpResult postConsoleRaw(String endpoint, AuthContext auth, Map<String, Object> body) {
        return requestConsoleRaw("POST", endpoint, auth, body);
    }

    private HttpResult putConsoleRaw(String endpoint, AuthContext auth, Map<String, Object> body) {
        return requestConsoleRaw("PUT", endpoint, auth, body);
    }

    private HttpResult getConsoleRaw(String endpoint, AuthContext auth) {
        try {
            URL url = new URL(endpoint);
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("GET");
            applyAuth(conn, auth);
            conn.setConnectTimeout(5000);
            conn.setReadTimeout(15000);
            int code = conn.getResponseCode();
            String raw = readBody(code >= 200 && code < 300 ? conn.getInputStream() : conn.getErrorStream());
            if (code < 200 || code >= 300) {
                log.warn("Dify console GET 失败 endpoint={} http={} body={}", endpoint, code, abbreviate(raw, 300));
            }
            return new HttpResult(code, raw);
        } catch (Exception e) {
            log.warn("Dify console GET 异常 endpoint={} err={}", endpoint, e.getMessage());
            return new HttpResult(-1, e.getMessage());
        }
    }

    private HttpResult requestConsoleRaw(String method, String endpoint, AuthContext auth, Map<String, Object> body) {
        try {
            URL url = new URL(endpoint);
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod(method);
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "application/json");
            applyAuth(conn, auth);
            conn.setConnectTimeout(5000);
            conn.setReadTimeout(20000);
            byte[] payload = JSON.toJSONString(body == null ? Collections.emptyMap() : body)
                    .getBytes(StandardCharsets.UTF_8);
            try (OutputStream os = conn.getOutputStream()) {
                os.write(payload);
            }
            int code = conn.getResponseCode();
            String raw = readBody(code >= 200 && code < 300 ? conn.getInputStream() : conn.getErrorStream());
            if (code < 200 || code >= 300) {
                log.warn("Dify console {} 失败 endpoint={} http={} body={}", method, endpoint, code, abbreviate(raw, 300));
            }
            return new HttpResult(code, raw);
        } catch (Exception e) {
            log.warn("Dify console {} 异常 endpoint={} err={}", method, endpoint, e.getMessage());
            return new HttpResult(-1, e.getMessage());
        }
    }

    private HttpResult postConsoleMultipart(String endpoint, AuthContext auth, String fieldName,
                                            String filename, String contentType, byte[] content) {
        String boundary = "----CodeAuditDifyPlugin" + System.currentTimeMillis();
        try {
            URL url = new URL(endpoint);
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("POST");
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "multipart/form-data; boundary=" + boundary);
            applyAuth(conn, auth);
            conn.setConnectTimeout(5000);
            conn.setReadTimeout(60000);
            try (OutputStream os = conn.getOutputStream()) {
                writeAscii(os, "--" + boundary + "\r\n");
                writeAscii(os, "Content-Disposition: form-data; name=\"" + fieldName
                        + "\"; filename=\"" + safeMultipartFilename(filename) + "\"\r\n");
                writeAscii(os, "Content-Type: " + firstNonBlank(contentType, "application/octet-stream") + "\r\n\r\n");
                os.write(content == null ? new byte[0] : content);
                writeAscii(os, "\r\n--" + boundary + "--\r\n");
            }
            int code = conn.getResponseCode();
            String raw = readBody(code >= 200 && code < 300 ? conn.getInputStream() : conn.getErrorStream());
            if (code < 200 || code >= 300) {
                log.warn("Dify console multipart POST 失败 endpoint={} http={} body={}", endpoint, code, abbreviate(raw, 300));
            }
            return new HttpResult(code, raw);
        } catch (Exception e) {
            log.warn("Dify console multipart POST 异常 endpoint={} err={}", endpoint, e.getMessage());
            return new HttpResult(-1, e.getMessage());
        }
    }

    private void applyAuth(HttpURLConnection conn, AuthContext auth) {
        if (auth == null) {
            return;
        }
        if (StringUtils.hasText(auth.authorization)) {
            conn.setRequestProperty("Authorization", auth.authorization);
        }
        if (StringUtils.hasText(auth.cookie)) {
            conn.setRequestProperty("Cookie", auth.cookie);
        }
        if (StringUtils.hasText(auth.csrfToken)) {
            conn.setRequestProperty("X-CSRF-Token", auth.csrfToken);
        }
    }

    // ── utils ────────────────────────────────────────────────────────────────

    private Map<String, Object> difyConsoleAuthMissingResult(String baseUrl) {
        Map<String, Object> result = new LinkedHashMap<>();
        ErrorResultMaps.markFailed(result, ErrorCode.BAD_REQUEST, "无法登录 Dify Console，请检查 Dify Console 邮箱和密码");
        result.put("baseUrl", baseUrl);
        return result;
    }

    private Map<String, Object> buildPluginProxyResult(String baseUrl, HttpResult resp, String arrayField) {
        Map<String, Object> result = new LinkedHashMap<>();
        boolean ok = resp != null && resp.statusCode >= 200 && resp.statusCode < 300;
        result.put("success", ok);
        result.put("baseUrl", baseUrl);
        result.put("httpStatus", resp == null ? -1 : resp.statusCode);
        JSONObject json = resp == null ? null : parseJsonQuietly(resp.body);
        if (json != null) {
            result.put("response", json);
            Object fieldValue = json.get(arrayField);
            if (fieldValue != null) {
                result.put(arrayField, fieldValue);
            }
            if ("plugins".equals(arrayField)) {
                Object total = json.get("total");
                result.put("total", total == null ? 0 : total);
            }
        } else if (resp != null && StringUtils.hasText(resp.body)) {
            result.put("responseText", resp.body);
        }
        String message = extractDifyResponseMessage(json,
                ok || resp == null ? "" : resp.body);
        if (!StringUtils.hasText(message)) {
            message = ok ? "Dify 插件接口调用成功" : "Dify 插件接口调用失败";
        }
        result.put("message", ok ? message : "Dify 插件接口调用失败：HTTP "
                + (resp == null ? -1 : resp.statusCode) + " " + abbreviate(message, 200));
        return result;
    }

    private String extractDifyResponseMessage(JSONObject json, String raw) {
        if (json != null) {
            String message = firstNonBlank(
                    json.getString("message"),
                    json.getString("error"),
                    json.getJSONObject("data") != null ? json.getJSONObject("data").getString("message") : null,
                    json.getJSONObject("data") != null ? json.getJSONObject("data").getString("error") : null
            );
            if (StringUtils.hasText(message)) {
                return message;
            }
        }
        return abbreviate(raw, 300);
    }

    private List<String> sanitizePluginIdentifiers(List<String> pluginUniqueIdentifiers) {
        if (pluginUniqueIdentifiers == null) {
            return Collections.emptyList();
        }
        List<String> result = new ArrayList<>();
        for (String identifier : pluginUniqueIdentifiers) {
            if (!StringUtils.hasText(identifier)) {
                continue;
            }
            String trimmed = identifier.trim();
            if (!result.contains(trimmed)) {
                result.add(trimmed);
            }
        }
        return result;
    }

    private String extractPluginUniqueIdentifier(JSONObject uploadJson) {
        if (uploadJson == null) {
            return "";
        }
        String id = firstNonBlank(
                uploadJson.getString("unique_identifier"),
                uploadJson.getString("plugin_unique_identifier")
        );
        if (StringUtils.hasText(id)) {
            return id;
        }
        JSONObject data = uploadJson.getJSONObject("data");
        if (data != null) {
            id = firstNonBlank(data.getString("unique_identifier"), data.getString("plugin_unique_identifier"));
            if (StringUtils.hasText(id)) {
                return id;
            }
        }
        JSONObject manifest = uploadJson.getJSONObject("manifest");
        if (manifest != null) {
            return firstNonBlank(manifest.getString("unique_identifier"), manifest.getString("plugin_unique_identifier"), "");
        }
        return "";
    }

    private String trimObjectString(Object value) {
        return value == null ? "" : String.valueOf(value).trim();
    }

    private String safeMultipartFilename(String filename) {
        String name = firstNonBlank(filename, "plugin.difypkg");
        return name.replace("\\", "_").replace("/", "_").replace("\"", "_");
    }

    private void writeAscii(OutputStream os, String value) throws java.io.IOException {
        os.write(value.getBytes(StandardCharsets.UTF_8));
    }

    private boolean isConfigured(AiModelSettingsDTO dto) {
        boolean hasModel = StringUtils.hasText(dto.getLlmModelAudit())
                || StringUtils.hasText(dto.getCustomModelName());
        boolean hasEndpoint = StringUtils.hasText(dto.getModelEndpoint());
        return dto.isModelApiKeyConfigured() && hasEndpoint && hasModel;
    }

    private String resolveApiUrl(String difyApiUrl, String difyBaseUrl) {
        if (StringUtils.hasText(difyApiUrl)) {
            String url = difyApiUrl.trim();
            if (url.contains("/v1/")) {
                return url;
            }
            return normalizeBase(url) + "/v1/chat-messages";
        }
        if (StringUtils.hasText(difyBaseUrl)) {
            return normalizeBase(difyBaseUrl) + "/v1/chat-messages";
        }
        return DifyEnvDefaults.LOCAL_DEV_CHAT_MESSAGES_URL;
    }

    private String normalizeBase(String base) {
        String b = base == null ? "" : base.trim();
        while (b.endsWith("/")) {
            b = b.substring(0, b.length() - 1);
        }
        int idx = b.indexOf("/v1/");
        if (idx > 0) {
            b = b.substring(0, idx);
        }
        if (b.endsWith("/v1")) {
            b = b.substring(0, b.length() - 3);
        }
        return b;
    }

    private String normalizeEndpoint(String endpoint) {
        if (!StringUtils.hasText(endpoint)) {
            return "";
        }
        String e = endpoint.trim();
        while (e.endsWith("/")) {
            e = e.substring(0, e.length() - 1);
        }
        return e;
    }

    private String normalizeModelType(String type) {
        if (!StringUtils.hasText(type)) {
            return DEFAULT_MODEL_TYPE;
        }
        String t = type.trim().toLowerCase(Locale.ROOT);
        if ("embedding".equals(t) || "text-embedding".equals(t) || "text_embedding".equals(t)) {
            return "text-embedding";
        }
        return "llm";
    }

    private String extractBase(String apiUrl) {
        if (!StringUtils.hasText(apiUrl)) {
            return DifyEnvDefaults.LOCAL_DEV_BASE_URL;
        }
        int idx = apiUrl.indexOf("/v1/");
        if (idx > 0) {
            return apiUrl.substring(0, idx);
        }
        return normalizeBase(apiUrl);
    }

    private String extractCredentialId(String body) {
        JSONObject obj = parseJsonQuietly(body);
        if (obj == null) {
            return "";
        }
        String id = firstNonBlank(
                obj.getString("credential_id"),
                obj.getString("id"),
                obj.getJSONObject("data") != null ? obj.getJSONObject("data").getString("credential_id") : null,
                obj.getJSONObject("data") != null ? obj.getJSONObject("data").getString("id") : null
        );
        return id == null ? "" : id;
    }

    private boolean looksLikeMissingCredentialId(String body) {
        if (!StringUtils.hasText(body)) {
            return false;
        }
        String lower = body.toLowerCase(Locale.ROOT);
        return lower.contains("credential_id")
                && (lower.contains("required") || lower.contains("field required") || lower.contains("missing"));
    }

    private JSONObject parseJsonQuietly(String raw) {
        if (!StringUtils.hasText(raw)) {
            return null;
        }
        try {
            return JSON.parseObject(raw);
        } catch (Exception e) {
            return null;
        }
    }

    private String abbreviate(String text, int max) {
        if (text == null) {
            return "";
        }
        String t = text.trim();
        if (t.length() <= max) {
            return t;
        }
        return t.substring(0, max) + "...";
    }

    private String urlEncodePath(String value) {
        try {
            // provider 可能含 /，如 langgenius/openai/openai；保留斜杠语义用逐段编码
            String[] parts = value.split("/");
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < parts.length; i++) {
                if (i > 0) {
                    sb.append('/');
                }
                sb.append(URLEncoder.encode(parts[i], "UTF-8").replace("+", "%20"));
            }
            return sb.toString();
        } catch (Exception e) {
            return value;
        }
    }

    private String buildCookieHeader(List<String> setCookies) {
        if (setCookies == null || setCookies.isEmpty()) {
            return null;
        }
        List<String> kvs = new ArrayList<>();
        for (String row : setCookies) {
            if (!StringUtils.hasText(row)) {
                continue;
            }
            String[] parts = row.split(";", 2);
            if (parts.length == 0) {
                continue;
            }
            String kv = parts[0].trim();
            if (!kv.contains("=")) {
                continue;
            }
            kvs.add(kv);
        }
        return kvs.isEmpty() ? null : String.join("; ", kvs);
    }

    private String extractCookieToken(String cookieHeader, String key) {
        if (!StringUtils.hasText(cookieHeader) || !StringUtils.hasText(key)) {
            return null;
        }
        String[] parts = cookieHeader.split(";");
        for (String part : parts) {
            String trimmed = part.trim();
            if (trimmed.startsWith(key + "=")) {
                String value = trimmed.substring((key + "=").length()).trim();
                return value.isEmpty() ? null : value;
            }
        }
        return null;
    }

    private String readBody(InputStream inputStream) {
        if (inputStream == null) {
            return "";
        }
        try (BufferedReader br = new BufferedReader(new InputStreamReader(inputStream, StandardCharsets.UTF_8))) {
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = br.readLine()) != null) {
                sb.append(line);
            }
            return sb.toString();
        } catch (Exception e) {
            return "";
        }
    }

    private String firstNonBlank(String... values) {
        if (values == null) {
            return null;
        }
        for (String v : values) {
            if (v != null && !v.trim().isEmpty()) {
                return v.trim();
            }
        }
        return null;
    }

    private String read(String key, String defaultVal) {
        return envRepo.findByVarName(key)
                .filter(e -> e.isEnabled() && e.getVarValue() != null && !e.getVarValue().isEmpty())
                .map(EnvVariable::getVarValue)
                .orElse(defaultVal);
    }

    /** 安装时注入的 DIFY_API_URL 是模型配置页和同步流程的权威地址。 */
    private String readDifyApiUrl() {
        String runtimeUrl = firstNonBlank(
                environment.getProperty(KEY_DIFY_API_URL),
                System.getenv(KEY_DIFY_API_URL));
        if (StringUtils.hasText(runtimeUrl)) {
            return resolveApiUrl(runtimeUrl, null);
        }
        return read(KEY_DIFY_API_URL, DifyEnvDefaults.LOCAL_DEV_CHAT_MESSAGES_URL);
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

    private static class LoginAuthResult {
        String accessToken;
        String cookieHeader;
        String csrfToken;

        boolean hasAnyAuth() {
            return StringUtils.hasText(accessToken) || StringUtils.hasText(cookieHeader);
        }
    }

    private static class AuthContext {
        final String name;
        final String authorization;
        final String cookie;
        final String csrfToken;

        AuthContext(String name, String authorization, String cookie, String csrfToken) {
            this.name = name;
            this.authorization = authorization;
            this.cookie = cookie;
            this.csrfToken = csrfToken;
        }

        static AuthContext bearer(String name, String token) {
            return new AuthContext(name, "Bearer " + token, null, null);
        }
    }

    private static class EndpointFetchResult {
        final List<Map<String, String>> models;
        final int statusCode;

        EndpointFetchResult(List<Map<String, String>> models, int statusCode) {
            this.models = models == null ? Collections.<Map<String, String>>emptyList() : models;
            this.statusCode = statusCode;
        }
    }

    private static class HttpResult {
        final int statusCode;
        final String body;

        HttpResult(int statusCode, String body) {
            this.statusCode = statusCode;
            this.body = body == null ? "" : body;
        }
    }
}
