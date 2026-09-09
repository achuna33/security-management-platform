package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResultMaps;

import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.entity.EnvVariable;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import com.codeaudit.code_audit_backend.config.DifyEnvDefaults;
import com.codeaudit.code_audit_backend.utils.DifyDslPaths;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.env.Environment;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.*;
import org.yaml.snakeyaml.DumperOptions;
import org.yaml.snakeyaml.Yaml;

/**
 * AI 模型配置读写 + 可用模型列表查询。
 * 模型列表仅从 Dify API 获取，不再返回内置静态候选列表。
 */
@RestController
@RequestMapping("/api/ai-audit/model-config")
@RequiredArgsConstructor
@Slf4j
public class ModelConfigController {

    private static final String KEY_DIFY_API_URL = "DIFY_API_URL";

    static final String KEY_LLM_RAG        = "DIFY_LLM_MODEL_RAG";
    static final String KEY_LLM_AUDIT      = "DIFY_LLM_MODEL_AUDIT";
    static final String KEY_EMBED_MODEL    = "DIFY_EMBEDDING_MODEL";
    static final String KEY_EMBED_PROVIDER = "DIFY_EMBEDDING_PROVIDER";
    static final String KEY_MODEL_API_KEY  = "DIFY_MODEL_API_KEY";
    static final String KEY_DIFY_USERNAME  = "Dify_UserName";
    static final String KEY_DIFY_EMAIL     = "Dify_Email";
    static final String KEY_DIFY_PASSWORD  = "Dify_Password";
    static final String DEFAULT_DSL_RELATIVE_PATH = DifyDslPaths.DEFAULT_DSL_RELATIVE_PATH;
    static final String DEFAULT_DSL_TEMPLATE_RELATIVE_PATH = DifyDslPaths.DEFAULT_DSL_TEMPLATE_RELATIVE_PATH;
    static final String PH_AUDIT_LLM_MODEL = "${AUDIT_LLM_MODEL}";
    static final String PH_AUDIT_LLM_PROVIDER = "${AUDIT_LLM_PROVIDER}";
    static final String PH_RAG_LLM_MODEL = "${RAG_LLM_MODEL}";
    static final String PH_RAG_LLM_PROVIDER = "${RAG_LLM_PROVIDER}";

    private final EnvVariableRepository envRepo;
    private final Environment environment;
    private volatile String cachedConsoleToken;
    private volatile long cachedConsoleTokenExpireAt;
    private volatile String cachedConsoleCookieHeader;

    // ── 配置读写 ──────────────────────────────────────────────────────────────

    @GetMapping
    public ResponseEntity<Map<String, String>> getConfig() {
        Map<String, String> cfg = new LinkedHashMap<>();
        cfg.put("llmModelRag",       read(KEY_LLM_RAG,        ""));
        cfg.put("llmModelAudit",     read(KEY_LLM_AUDIT,      ""));
        cfg.put("embeddingModel",    read(KEY_EMBED_MODEL,    ""));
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

        write(KEY_LLM_RAG,        llmRag, "RAG生成模型");
        write(KEY_LLM_AUDIT,      llmAudit, "代码审计模型");
        // §8.1#1b 模型名双写共享键（仅此键族；凭据类只走 AiModelSettingsService）
        if (!llmAudit.trim().isEmpty()) {
            write("LLM_AUDIT_MODEL", llmAudit.trim(), "审计默认模型（共享）");
        }
        if (!llmRag.trim().isEmpty()) {
            write("LLM_RAG_MODEL", llmRag.trim(), "RAG默认模型（共享）");
        }
        write(KEY_EMBED_MODEL,    embedModel, "嵌入模型名称");
        write(KEY_EMBED_PROVIDER, embedProvider, "嵌入模型提供商");

        Map<String, Object> syncResult = syncDefaultModelsToDify(llmAudit, llmRag, embedModel, embedProvider);
        Map<String, Object> dslSync = syncDslFileWithModelConfig(llmAudit, llmRag, embedModel, embedProvider);
        Map<String, Object> ok = new LinkedHashMap<>();
        ok.put("success", true);
        ok.put("difySync", syncResult);
        ok.put("dslSync", dslSync);
        return ResponseEntity.ok(ok);
    }

    // ── 可用模型列表（仅 Dify）───────────────────────────────────────────────

    /**
     * @param type llm | embedding
     * @return [{value, label, provider}]
     */
    @GetMapping("/models")
    public ResponseEntity<List<Map<String, String>>> getAvailableModels(
            @RequestParam(defaultValue = "llm") String type) {

        List<Map<String, String>> models = fetchFromDify(type);
        return ResponseEntity.ok(models);
    }

    // ── Dify 模型 API 查询 ───────────────────────────────────────────────────

    private List<Map<String, String>> fetchFromDify(String type) {
        List<Map<String, String>> result = new ArrayList<>();
        try {
            String apiUrl  = readDifyApiUrl();
            String baseUrl = extractBase(apiUrl);
            String difyType = "embedding".equals(type) ? "text-embedding" : "llm";
            List<String> endpoints = Arrays.asList(
                    baseUrl + "/console/api/workspaces/current/models/model-types/" + difyType,
                    baseUrl + "/v1/workspaces/current/models/model-types/" + difyType
            );
            List<AuthContext> authCandidates = buildAuthCandidates(baseUrl);
            if (authCandidates.isEmpty()) {
                log.debug("Dify 模型接口未找到可用鉴权方式（未配置 key 或账号密码）");
                return result;
            }
            boolean has401 = false;
            for (String endpoint : endpoints) {
                for (AuthContext authContext : authCandidates) {
                    EndpointFetchResult fetchResult = fetchModelsFromEndpoint(endpoint, authContext);
                    if (fetchResult.statusCode == 401) {
                        has401 = true;
                    }
                    List<Map<String, String>> fromEndpoint = fetchResult.models;
                    if (!fromEndpoint.isEmpty()) {
                        log.info("Dify 模型 API 返回 {} 个{}模型，endpoint={}，auth={}", fromEndpoint.size(), type, endpoint, authContext.name);
                        return fromEndpoint;
                    }
                }
            }
            if (has401) {
                log.info("Dify 模型 API 出现 401，尝试清理 console 缓存并重新登录后重试，type={}", type);
                invalidateConsoleAuthCache();
                authCandidates = buildAuthCandidates(baseUrl);
                for (String endpoint : endpoints) {
                    for (AuthContext authContext : authCandidates) {
                        EndpointFetchResult retryResult = fetchModelsFromEndpoint(endpoint, authContext);
                        if (!retryResult.models.isEmpty()) {
                            log.info("Dify 模型 API 重试成功，返回 {} 个{}模型，endpoint={}，auth={}",
                                    retryResult.models.size(), type, endpoint, authContext.name);
                            return retryResult.models;
                        }
                    }
                }
            }
            log.debug("Dify 模型 API 未返回可用模型，type={}", type);
        } catch (Exception e) {
            log.debug("查询 Dify 模型列表失败: {}", e.getMessage());
        }
        return result;
    }

    private EndpointFetchResult fetchModelsFromEndpoint(String endpoint, AuthContext authContext) {
        List<Map<String, String>> result = new ArrayList<>();
        int statusCode = -1;
        try {
            URL url = new URL(endpoint);
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("GET");
            if (authContext.authorization != null && !authContext.authorization.isEmpty()) {
                conn.setRequestProperty("Authorization", authContext.authorization);
            }
            if (authContext.cookie != null && !authContext.cookie.isEmpty()) {
                conn.setRequestProperty("Cookie", authContext.cookie);
            }
            if (authContext.csrfToken != null && !authContext.csrfToken.isEmpty()) {
                conn.setRequestProperty("X-CSRF-Token", authContext.csrfToken);
            }
            conn.setConnectTimeout(5000);
            conn.setReadTimeout(8000);

            int code = conn.getResponseCode();
            statusCode = code;
            if (code < 200 || code >= 300) {
                log.debug("Dify 模型 API 返回 HTTP {}，endpoint={}，auth={}", code, endpoint, authContext.name);
                return new EndpointFetchResult(result, statusCode);
            }
            StringBuilder sb = new StringBuilder();
            try (BufferedReader br = new BufferedReader(
                    new InputStreamReader(conn.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = br.readLine()) != null) sb.append(line);
            }
            JSONObject resp = JSON.parseObject(sb.toString());
            JSONArray data = resp.getJSONArray("data");
            if (data == null) return new EndpointFetchResult(result, statusCode);

            for (int i = 0; i < data.size(); i++) {
                JSONObject providerObj = data.getJSONObject(i);
                String provider = providerObj.getString("provider");
                JSONArray models = providerObj.getJSONArray("models");
                if (models == null) continue;
                for (int j = 0; j < models.size(); j++) {
                    JSONObject m = models.getJSONObject(j);
                    String status = m.getString("status");
                    // 某些 Dify 版本不会返回 status，缺省时按可用处理。
                    if (status != null && !status.isEmpty() && !"active".equalsIgnoreCase(status)) continue;
                    String modelName = firstNonBlank(m.getString("model"), m.getString("name"), m.getString("id"));
                    if (modelName == null || modelName.isEmpty()) continue;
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

    private List<AuthContext> buildAuthCandidates(String baseUrl) {
        List<AuthContext> headers = new ArrayList<>();
        // 1) 优先显式配置的模型 key
        String modelApiKey = read(KEY_MODEL_API_KEY, "");
        if (!modelApiKey.isEmpty()) headers.add(AuthContext.bearer("model_api_key", modelApiKey));
        // 2) 通过 console 登录获取 token（用户要求的方式）
        AuthContext consoleAuth = getConsoleAuth(baseUrl);
        if (consoleAuth != null) headers.add(consoleAuth);
        return headers;
    }

    private Map<String, Object> syncDefaultModelsToDify(String llmAudit, String llmRag,
                                                         String embeddingModel, String embeddingProvider) {
        Map<String, Object> result = new LinkedHashMap<>();
        String apiUrl = readDifyApiUrl();
        String baseUrl = extractBase(apiUrl);
        AuthContext consoleAuth = getConsoleAuth(baseUrl);
        if (consoleAuth == null) {
            result.put("attempted", false);
            result.put("message", "未获取到 Dify Console 登录态，跳过同步");
            return result;
        }

        List<Map<String, Object>> modelSettings = new ArrayList<>();

        String llmModel = firstNonBlank(llmAudit, llmRag);
        if (llmModel != null && !llmModel.isEmpty()) {
            String llmProvider = resolveProviderByModel("llm", llmModel, consoleAuth, baseUrl);
            if (llmProvider != null && !llmProvider.isEmpty()) {
                Map<String, Object> item = new LinkedHashMap<>();
                item.put("model_type", "llm");
                item.put("model", llmModel);
                item.put("provider", llmProvider);
                modelSettings.add(item);
            } else {
                result.put("llm", "skip: 未匹配到provider");
            }
        }

        if (embeddingModel != null && !embeddingModel.trim().isEmpty()) {
            String provider = embeddingProvider != null ? embeddingProvider.trim() : "";
            if (provider.isEmpty()) {
                provider = resolveProviderByModel("embedding", embeddingModel, consoleAuth, baseUrl);
            }
            if (provider != null && !provider.isEmpty()) {
                Map<String, Object> item = new LinkedHashMap<>();
                item.put("model_type", "text-embedding");
                item.put("model", embeddingModel.trim());
                item.put("provider", provider);
                modelSettings.add(item);
            } else {
                result.put("embedding", "skip: 未匹配到provider");
            }
        }

        if (modelSettings.isEmpty()) {
            result.put("attempted", false);
            result.put("message", "无可同步模型（缺少 model/provider）");
            return result;
        }

        JSONObject resp = postConsoleDefaultModel(baseUrl, consoleAuth, modelSettings);
        boolean success = resp != null && "success".equalsIgnoreCase(resp.getString("result"));
        result.put("attempted", true);
        result.put("success", success);
        result.put("modelSettings", modelSettings);
        if (resp != null) {
            result.put("response", resp);
        } else {
            result.put("message", "Dify default-model 接口无响应或失败");
        }
        return result;
    }

    private String resolveProviderByModel(String type, String modelName, AuthContext auth, String baseUrl) {
        if (modelName == null || modelName.trim().isEmpty()) return "";
        String expected = modelName.trim();
        List<String> endpoints = Arrays.asList(
                baseUrl + "/v1/workspaces/current/models/model-types/" + ("embedding".equals(type) ? "text-embedding" : "llm"),
                baseUrl + "/console/api/workspaces/current/models/model-types/" + ("embedding".equals(type) ? "text-embedding" : "llm")
        );
        for (String endpoint : endpoints) {
            EndpointFetchResult fetchResult = fetchModelsFromEndpoint(endpoint, auth);
            List<Map<String, String>> models = fetchResult.models;
            for (Map<String, String> item : models) {
                if (expected.equals(item.get("value"))) {
                    return item.getOrDefault("provider", "");
                }
            }
        }
        return "";
    }

    private JSONObject postConsoleDefaultModel(String baseUrl, AuthContext auth, List<Map<String, Object>> modelSettings) {
        String endpoint = baseUrl + "/console/api/workspaces/current/default-model";
        try {
            URL url = new URL(endpoint);
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("POST");
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "application/json");
            if (auth.authorization != null && !auth.authorization.isEmpty()) {
                conn.setRequestProperty("Authorization", auth.authorization);
            }
            if (auth.cookie != null && !auth.cookie.isEmpty()) {
                conn.setRequestProperty("Cookie", auth.cookie);
            }
            if (auth.csrfToken != null && !auth.csrfToken.isEmpty()) {
                conn.setRequestProperty("X-CSRF-Token", auth.csrfToken);
            }
            conn.setConnectTimeout(5000);
            conn.setReadTimeout(8000);

            Map<String, Object> body = new LinkedHashMap<>();
            body.put("model_settings", modelSettings);
            byte[] payload = JSON.toJSONString(body).getBytes(StandardCharsets.UTF_8);
            try (OutputStream os = conn.getOutputStream()) {
                os.write(payload);
            }

            int code = conn.getResponseCode();
            String raw = readBody(code >= 200 && code < 300 ? conn.getInputStream() : conn.getErrorStream());
            if (code < 200 || code >= 300) {
                log.warn("Dify default-model 同步失败 HTTP {} body={}", code, raw);
                return raw == null || raw.isEmpty() ? null : JSON.parseObject(raw);
            }
            return raw == null || raw.isEmpty() ? new JSONObject() : JSON.parseObject(raw);
        } catch (Exception e) {
            log.warn("调用 Dify default-model 接口异常: {}", e.getMessage());
            return null;
        }
    }

    private Map<String, Object> syncDslFileWithModelConfig(String llmAudit, String llmRag,
                                                           String embeddingModel, String embeddingProvider) {
        Map<String, Object> result = new LinkedHashMap<>();
        Path dslPath = locateDslFile();
        if (dslPath == null) {
            result.put("attempted", false);
            result.put("message", "未找到 DSL 文件: " + DEFAULT_DSL_RELATIVE_PATH);
            return result;
        }
        try {
            String apiUrl = readDifyApiUrl();
            String baseUrl = extractBase(apiUrl);
            AuthContext auth = getConsoleAuth(baseUrl);

            String llmAuditModel = llmAudit == null ? "" : llmAudit.trim();
            String llmRagModel = llmRag == null ? "" : llmRag.trim();
            String llmAuditProvider = llmAuditModel.isEmpty() || auth == null
                    ? ""
                    : resolveProviderByModel("llm", llmAuditModel, auth, baseUrl);
            String llmRagProvider = llmRagModel.isEmpty() || auth == null
                    ? ""
                    : resolveProviderByModel("llm", llmRagModel, auth, baseUrl);
            Path templatePath = ensureDslTemplateFile(dslPath);
            if (templatePath == null || !Files.exists(templatePath)) {
                result.put("attempted", false);
                ErrorResultMaps.markFailed(result, ErrorCode.BAD_REQUEST, "DSL 模板不存在且初始化失败");
                return result;
            }
            String templateText = readFileAsString(templatePath);
            String rendered = templateText
                    .replace(PH_AUDIT_LLM_MODEL, llmAuditModel)
                    .replace(PH_AUDIT_LLM_PROVIDER, llmAuditProvider)
                    .replace(PH_RAG_LLM_MODEL, llmRagModel)
                    .replace(PH_RAG_LLM_PROVIDER, llmRagProvider);
            writeStringToFile(dslPath, rendered);
            Path supplementTemplatePath = DifyDslPaths.locateSupplementTemplateFile();
            Path supplementDslPath = null;
            if (supplementTemplatePath != null && Files.exists(supplementTemplatePath)) {
                String supplementRendered = readFileAsString(supplementTemplatePath)
                        .replace(PH_AUDIT_LLM_MODEL, llmAuditModel)
                        .replace(PH_AUDIT_LLM_PROVIDER, llmAuditProvider)
                        .replace(PH_RAG_LLM_MODEL, llmRagModel)
                        .replace(PH_RAG_LLM_PROVIDER, llmRagProvider);
                supplementDslPath = dslPath.getParent().resolve(DifyDslPaths.DSL_SUPPLEMENT_FILE_NAME);
                writeStringToFile(supplementDslPath, supplementRendered);
            }
            // 全局 DIFY_DSL_APP_ID 已弃用：模型配置仅更新本地 DSL 模板文件。
            // 项目级 Dify 导入/发布请走 RAG 项目接口（按 projectId 隔离）。
            Map<String, Object> importResult = new LinkedHashMap<>();
            importResult.put("attempted", false);
            importResult.put("message", "全局 Dify DSL 同步已下线，请使用项目级工作流同步接口");

            result.put("attempted", true);
            result.put("success", true);
            result.put("mode", "template_render");
            result.put("dslPath", dslPath.toString());
            result.put("templatePath", templatePath.toString());
            if (supplementTemplatePath != null) {
                result.put("supplementTemplatePath", supplementTemplatePath.toString());
            }
            if (supplementDslPath != null) {
                result.put("supplementDslPath", supplementDslPath.toString());
            }
            result.put("auditModel", llmAuditModel);
            result.put("auditProvider", llmAuditProvider);
            result.put("ragModel", llmRagModel);
            result.put("ragProvider", llmRagProvider);
            result.put("embeddingModel", embeddingModel == null ? "" : embeddingModel.trim());
            result.put("embeddingProvider", embeddingProvider == null ? "" : embeddingProvider.trim());
            result.put("difyImport", importResult);
            return result;
        } catch (Exception e) {
            result.put("attempted", true);
            ErrorResultMaps.markFailed(result, ErrorCode.BAD_REQUEST, "DSL 同步失败: " + e.getMessage());
            return result;
        }
    }

    private Map<String, Object> importDslToDify(String baseUrl, AuthContext auth, String yamlContent) {
        Map<String, Object> result = new LinkedHashMap<>();
        if (yamlContent == null || yamlContent.trim().isEmpty()) {
            result.put("attempted", false);
            result.put("message", "yaml_content 为空");
            return result;
        }
        String endpoint = baseUrl + "/console/api/apps/imports";
        try {
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("mode", "yaml-content");
            body.put("yaml_content", yamlContent);
            String appId = "";
            boolean hasConfiguredAppId = appId != null && !appId.trim().isEmpty();
            if (hasConfiguredAppId) {
                body.put("app_id", appId.trim());
            }

            JSONObject importResp = postConsoleJson(endpoint, auth, body);
            if (importResp == null) {
                result.put("attempted", true);
                ErrorResultMaps.markFailed(result, ErrorCode.BAD_REQUEST, "导入接口无响应");
                return result;
            }
            String status = importResp.getString("status");
            result.put("attempted", true);
            result.put("response", importResp);
            result.put("status", status == null ? "" : status);

            JSONObject finalResp = importResp;
            if ("pending".equalsIgnoreCase(status)) {
                String importId = importResp.getString("id");
                if (importId != null && !importId.isEmpty()) {
                    JSONObject confirmResp = postConsoleJson(baseUrl + "/console/api/apps/imports/" + importId + "/confirm",
                            auth, Collections.emptyMap());
                    result.put("confirmResponse", confirmResp);
                    if (confirmResp != null) {
                        finalResp = confirmResp;
                    }
                    String confirmStatus = confirmResp != null ? confirmResp.getString("status") : "";
                    result.put("success", "completed".equalsIgnoreCase(confirmStatus)
                            || "completed_with_warnings".equalsIgnoreCase(confirmStatus));
                } else {
                    ErrorResultMaps.markFailed(result, ErrorCode.BAD_REQUEST, "导入 pending 但缺少 import id");
                }
            } else {
                result.put("success", "completed".equalsIgnoreCase(status)
                        || "completed_with_warnings".equalsIgnoreCase(status));
            }

            // 全局 DIFY_DSL_APP_ID 已弃用，不再回写 env。
            String effectiveAppId = hasConfiguredAppId ? appId.trim() : "";
            if (!hasConfiguredAppId && Boolean.TRUE.equals(result.get("success"))) {
                String createdAppId = extractAppIdFromImportResponse(finalResp, importResp);
                if (createdAppId != null && !createdAppId.isEmpty()) {
                    result.put("createdAppId", createdAppId);
                    result.put("dslAppIdSaved", false);
                    effectiveAppId = createdAppId;
                } else {
                    result.put("dslAppIdSaved", false);
                    result.put("dslAppIdSaveMessage", "导入成功但未从响应中解析到 app_id");
                }
            }

            if (effectiveAppId != null && !effectiveAppId.isEmpty() && Boolean.TRUE.equals(result.get("success"))) {
                Map<String, Object> publishAndKey = publishWorkflowAndSyncApiKey(baseUrl, auth, effectiveAppId);
                result.put("publishAndApiKey", publishAndKey);
            } else {
                result.put("publishAndApiKey", Collections.singletonMap("attempted", false));
            }
            return result;
        } catch (Exception e) {
            result.put("attempted", true);
            ErrorResultMaps.markFailed(result, ErrorCode.BAD_REQUEST, "导入 DSL 到 Dify 失败: " + e.getMessage());
            return result;
        }
    }

    private Map<String, Object> publishWorkflowAndSyncApiKey(String baseUrl, AuthContext auth, String appId) {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("attempted", true);
        result.put("appId", appId);
        try {
            JSONObject publishResp = postConsoleJson(
                    baseUrl + "/console/api/apps/" + appId + "/workflows/publish",
                    auth,
                    Collections.emptyMap()
            );
            boolean publishSuccess = publishResp != null && "success".equalsIgnoreCase(publishResp.getString("result"));
            result.put("publishSuccess", publishSuccess);
            result.put("publishResponse", publishResp);

            if (!publishSuccess) {
                result.put("apiKeySynced", false);
                result.put("message", "工作流发布失败，跳过 API Key 同步");
                return result;
            }

            JSONObject keysResp = getConsoleJson(baseUrl + "/console/api/apps/" + appId + "/api-keys", auth);
            String apiToken = extractFirstApiToken(keysResp);
            JSONObject createdKeyResp = null;
            if (apiToken == null || apiToken.isEmpty()) {
                createdKeyResp = postConsoleJson(baseUrl + "/console/api/apps/" + appId + "/api-keys", auth, Collections.emptyMap());
                apiToken = createdKeyResp != null ? createdKeyResp.getString("token") : "";
            }

            if (apiToken != null && !apiToken.isEmpty()) {
                result.put("apiKeySynced", false);
                result.put("message", "全局 DIFY_API_KEY 已弃用，未写入 env_variables");
            } else {
                result.put("apiKeySynced", false);
                result.put("message", "未获取到应用 API Key");
            }
            result.put("apiKeysResponse", keysResp);
            result.put("createdApiKeyResponse", createdKeyResp);
            return result;
        } catch (Exception e) {
            result.put("publishSuccess", false);
            result.put("apiKeySynced", false);
            result.put("message", "发布并同步 API Key 失败: " + e.getMessage());
            return result;
        }
    }

    private String extractFirstApiToken(JSONObject keysResp) {
        if (keysResp == null) return "";
        JSONArray data = keysResp.getJSONArray("data");
        if (data == null || data.isEmpty()) return "";
        JSONObject first = data.getJSONObject(0);
        if (first == null) return "";
        return first.getString("token");
    }

    private String extractAppIdFromImportResponse(JSONObject... responses) {
        if (responses == null) return "";
        for (JSONObject resp : responses) {
            if (resp == null) continue;
            String appId = firstNonBlank(
                    resp.getString("app_id"),
                    resp.getString("appId")
            );
            if (appId != null && !appId.isEmpty()) return appId;
            JSONObject data = resp.getJSONObject("data");
            if (data != null) {
                appId = firstNonBlank(data.getString("app_id"), data.getString("appId"), data.getString("id"));
                if (appId != null && !appId.isEmpty()) return appId;
            }
        }
        return "";
    }

    private JSONObject postConsoleJson(String endpoint, AuthContext auth, Map<String, Object> body) {
        try {
            URL url = new URL(endpoint);
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("POST");
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "application/json");
            if (auth.authorization != null && !auth.authorization.isEmpty()) {
                conn.setRequestProperty("Authorization", auth.authorization);
            }
            if (auth.cookie != null && !auth.cookie.isEmpty()) {
                conn.setRequestProperty("Cookie", auth.cookie);
            }
            if (auth.csrfToken != null && !auth.csrfToken.isEmpty()) {
                conn.setRequestProperty("X-CSRF-Token", auth.csrfToken);
            }
            conn.setConnectTimeout(5000);
            conn.setReadTimeout(15000);

            byte[] payload = JSON.toJSONString(body).getBytes(StandardCharsets.UTF_8);
            try (OutputStream os = conn.getOutputStream()) {
                os.write(payload);
            }

            int code = conn.getResponseCode();
            String raw = readBody(code >= 200 && code < 300 ? conn.getInputStream() : conn.getErrorStream());
            if (code < 200 || code >= 300) {
                log.warn("调用 Dify console 接口失败 endpoint={} http={} body={}", endpoint, code, raw);
                return raw == null || raw.isEmpty() ? null : JSON.parseObject(raw);
            }
            return raw == null || raw.isEmpty() ? new JSONObject() : JSON.parseObject(raw);
        } catch (Exception e) {
            log.warn("调用 Dify console 接口异常 endpoint={} err={}", endpoint, e.getMessage());
            return null;
        }
    }

    private JSONObject getConsoleJson(String endpoint, AuthContext auth) {
        try {
            URL url = new URL(endpoint);
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("GET");
            if (auth.authorization != null && !auth.authorization.isEmpty()) {
                conn.setRequestProperty("Authorization", auth.authorization);
            }
            if (auth.cookie != null && !auth.cookie.isEmpty()) {
                conn.setRequestProperty("Cookie", auth.cookie);
            }
            if (auth.csrfToken != null && !auth.csrfToken.isEmpty()) {
                conn.setRequestProperty("X-CSRF-Token", auth.csrfToken);
            }
            conn.setConnectTimeout(5000);
            conn.setReadTimeout(15000);
            int code = conn.getResponseCode();
            String raw = readBody(code >= 200 && code < 300 ? conn.getInputStream() : conn.getErrorStream());
            if (code < 200 || code >= 300) {
                log.warn("调用 Dify console GET 接口失败 endpoint={} http={} body={}", endpoint, code, raw);
                return raw == null || raw.isEmpty() ? null : JSON.parseObject(raw);
            }
            return raw == null || raw.isEmpty() ? new JSONObject() : JSON.parseObject(raw);
        } catch (Exception e) {
            log.warn("调用 Dify console GET 接口异常 endpoint={} err={}", endpoint, e.getMessage());
            return null;
        }
    }

    int patchDslModelsWithPlaceholders(Map<String, Object> root) {
        Object workflowObj = root.get("workflow");
        if (!(workflowObj instanceof Map)) return 0;
        Map<String, Object> workflow = (Map<String, Object>) workflowObj;
        Object graphObj = workflow.get("graph");
        if (!(graphObj instanceof Map)) return 0;
        Map<String, Object> graph = (Map<String, Object>) graphObj;
        Object nodesObj = graph.get("nodes");
        if (!(nodesObj instanceof List)) return 0;
        List<?> nodes = (List<?>) nodesObj;
        int changed = 0;
        for (Object nodeObj : nodes) {
            if (!(nodeObj instanceof Map)) continue;
            Map<String, Object> node = (Map<String, Object>) nodeObj;
            Object dataObj = node.get("data");
            if (!(dataObj instanceof Map)) continue;
            Map<String, Object> data = (Map<String, Object>) dataObj;
            String title = String.valueOf(data.getOrDefault("title", ""));
            Object modelObj = data.get("model");
            if (!(modelObj instanceof Map)) continue;
            Map<String, Object> model = (Map<String, Object>) modelObj;

            if (isAuditModelNodeTitle(title)) {
                model.put("name", PH_AUDIT_LLM_MODEL);
                model.put("provider", PH_AUDIT_LLM_PROVIDER);
                changed++;
            } else if (title.contains("知识库生成大模型")) {
                model.put("name", PH_RAG_LLM_MODEL);
                model.put("provider", PH_RAG_LLM_PROVIDER);
                changed++;
            }
        }
        return changed;
    }

    private boolean isAuditModelNodeTitle(String title) {
        return title.contains("代码审计大模型")
                || title.contains("补码再审大模型")
                || title.contains("参数提取器")
                || title.contains("再审参数提取");
    }

    private Path ensureDslTemplateFile(Path dslPath) {
        Path templatePath = locateDslTemplateFile();
        if (templatePath != null && Files.exists(templatePath)) return templatePath;
        if (dslPath == null || !Files.exists(dslPath)) return null;
        try {
            Yaml yamlReader = new Yaml();
            Map<String, Object> root;
            try (BufferedReader br = Files.newBufferedReader(dslPath, StandardCharsets.UTF_8)) {
                Object loaded = yamlReader.load(br);
                if (!(loaded instanceof Map)) return null;
                root = (Map<String, Object>) loaded;
            }
            int changed = patchDslModelsWithPlaceholders(root);
            if (changed <= 0) return null;

            Path out = dslPath.getParent().resolve(Paths.get(DEFAULT_DSL_TEMPLATE_RELATIVE_PATH).getFileName());
            DumperOptions options = new DumperOptions();
            options.setDefaultFlowStyle(DumperOptions.FlowStyle.BLOCK);
            options.setPrettyFlow(true);
            options.setAllowUnicode(true);
            Yaml yamlWriter = new Yaml(options);
            try (java.io.Writer writer = Files.newBufferedWriter(out, StandardCharsets.UTF_8)) {
                yamlWriter.dump(root, writer);
            }
            return out.normalize();
        } catch (Exception e) {
            log.warn("初始化 DSL 模板失败: {}", e.getMessage());
            return null;
        }
    }

    private Path locateDslFile() {
        return DifyDslPaths.locateSourceDslFile();
    }

    private Path locateDslTemplateFile() {
        return DifyDslPaths.locateSourceTemplateFile();
    }

    private String readBody(InputStream inputStream) {
        if (inputStream == null) return "";
        try (BufferedReader br = new BufferedReader(new InputStreamReader(inputStream, StandardCharsets.UTF_8))) {
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = br.readLine()) != null) sb.append(line);
            return sb.toString();
        } catch (Exception e) {
            return "";
        }
    }

    private String readFileAsString(Path path) throws Exception {
        byte[] bytes = Files.readAllBytes(path);
        return new String(bytes, StandardCharsets.UTF_8);
    }

    private void writeStringToFile(Path path, String content) throws Exception {
        byte[] bytes = (content == null ? "" : content).getBytes(StandardCharsets.UTF_8);
        Files.write(path, bytes);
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
            String username = read(KEY_DIFY_USERNAME, read("DIFY_USERNAME", "")).trim();
            String email = read(KEY_DIFY_EMAIL, read("DIFY_EMAIL", "")).trim();
            if (email.isEmpty() && username.contains("@")) {
                email = username;
            }
            String password = read(KEY_DIFY_PASSWORD, read("DIFY_PASSWORD", "")).trim();
            if (email.isEmpty() || password.isEmpty()) {
                log.debug("未配置 Dify 登录邮箱/密码（{} 或 DIFY_EMAIL，{}）", KEY_DIFY_EMAIL, KEY_DIFY_PASSWORD);
                return null;
            }
            LoginAuthResult auth = loginConsoleAndGetAuth(baseUrl, email, password);
            if (auth != null && (auth.accessToken != null || auth.cookieHeader != null)) {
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
        // 先尝试 Base64 编码密码（部分部署要求），失败再回退明文。
        String encodedPassword = Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8));
        LoginAuthResult token = loginConsoleAndGetTokenOnce(endpoint, email, encodedPassword, true);
        if (token != null && token.hasAnyAuth()) return token;
        return loginConsoleAndGetTokenOnce(endpoint, email, password, false);
    }

    private LoginAuthResult loginConsoleAndGetTokenOnce(String endpoint, String email, String passwordValue, boolean encoded) {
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
                log.debug("Dify console 登录失败 HTTP {}，endpoint={}，passwordEncoded={}", code, endpoint, encoded);
                return null;
            }
            StringBuilder sb = new StringBuilder();
            try (BufferedReader br = new BufferedReader(
                    new InputStreamReader(conn.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = br.readLine()) != null) sb.append(line);
            }
            JSONObject resp = JSON.parseObject(sb.toString());
            String tokenInBody = firstNonBlank(
                    resp.getString("access_token"),
                    resp.getString("token"),
                    resp.getJSONObject("data") != null ? resp.getJSONObject("data").getString("access_token") : null,
                    resp.getJSONObject("data") != null ? resp.getJSONObject("data").getString("token") : null
            );
            LoginAuthResult result = new LoginAuthResult();
            if (tokenInBody != null && !tokenInBody.isEmpty()) {
                result.accessToken = tokenInBody;
            }
            // Dify 新版本把 token 放到 Set-Cookie：access_token / refresh_token / csrf_token。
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
            if (result.accessToken == null && accessTokenInCookie != null && !accessTokenInCookie.isEmpty()) {
                result.accessToken = accessTokenInCookie;
            }
            result.cookieHeader = cookieHeader;
            result.csrfToken = extractCookieToken(cookieHeader, "csrf_token");
            if (result.hasAnyAuth()) {
                return result;
            }
            // 某些网关会把 access_token 放在响应头。
            String authHeader = conn.getHeaderField("Authorization");
            if (authHeader != null && authHeader.toLowerCase(Locale.ROOT).startsWith("bearer ")) {
                result.accessToken = authHeader.substring("bearer ".length()).trim();
                return result;
            }
            log.debug("Dify console 登录成功但响应中未找到 token/cookie，endpoint={}，headerKeys={}",
                    endpoint, headerFields.keySet());
            return null;
        } catch (Exception e) {
            log.debug("Dify console 登录异常 endpoint={} passwordEncoded={} err={}", endpoint, encoded, e.getMessage());
            return null;
        }
    }

    private String buildCookieHeader(List<String> setCookies) {
        if (setCookies == null || setCookies.isEmpty()) return null;
        List<String> kvs = new ArrayList<>();
        for (String row : setCookies) {
            if (row == null || row.isEmpty()) continue;
            String[] parts = row.split(";", 2);
            if (parts.length == 0) continue;
            String kv = parts[0].trim();
            if (!kv.contains("=")) continue;
            kvs.add(kv);
        }
        if (kvs.isEmpty()) return null;
        return String.join("; ", kvs);
    }

    private String extractCookieToken(String cookieHeader, String key) {
        if (cookieHeader == null || cookieHeader.isEmpty() || key == null || key.isEmpty()) return null;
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

    private static class LoginAuthResult {
        String accessToken;
        String cookieHeader;
        String csrfToken;

        boolean hasAnyAuth() {
            return (accessToken != null && !accessToken.isEmpty())
                    || (cookieHeader != null && !cookieHeader.isEmpty());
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

    private String firstNonBlank(String... values) {
        if (values == null) return null;
        for (String v : values) {
            if (v != null && !v.trim().isEmpty()) return v.trim();
        }
        return null;
    }

    private String extractBase(String apiUrl) {
        if (apiUrl == null || apiUrl.trim().isEmpty()) {
            return DifyEnvDefaults.LOCAL_DEV_BASE_URL;
        }
        String url = apiUrl.trim();
        int idx = url.indexOf("/v1/");
        if (idx > 0) {
            return normalizeBase(url.substring(0, idx));
        }
        return normalizeBase(url);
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

    // ── DB 工具 ───────────────────────────────────────────────────────────────

    private String read(String key, String defaultVal) {
        return envRepo.findByVarName(key)
                .filter(e -> e.isEnabled() && e.getVarValue() != null && !e.getVarValue().isEmpty())
                .map(EnvVariable::getVarValue)
                .orElse(defaultVal);
    }

    private String readDifyApiUrl() {
        String runtimeUrl = firstNonBlank(
                environment.getProperty(KEY_DIFY_API_URL),
                System.getenv(KEY_DIFY_API_URL));
        if (runtimeUrl != null && !runtimeUrl.trim().isEmpty()) {
            String url = runtimeUrl.trim();
            if (url.contains("/v1/")) {
                return url;
            }
            return normalizeBase(url) + "/v1/chat-messages";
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
}
