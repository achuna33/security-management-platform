package com.codeaudit.code_audit_backend.controller;

import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.audit.ai.engine.AiModelConfigSyncStateService;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditSkillMode;
import com.codeaudit.code_audit_backend.audit.ai.engine.SharedModelConfigStore;
import com.codeaudit.code_audit_backend.audit.ai.engine.LlmProtocol;
import com.codeaudit.code_audit_backend.audit.ai.engine.SharedModelConfig;
import com.codeaudit.code_audit_backend.audit.ai.engine.SharedModelConfigResolver;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineConfigService;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker;
import com.codeaudit.code_audit_backend.entity.SkillEngineConfig;
import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 技能检测引擎管理 API：skillMode 双模式配置（DIFY/SKILL）、SKILL 直连参数、连通性测试与模型列表。
 * 走默认 JWT 认证。
 */
@RestController
@RequestMapping("/api/ai-audit/skill-engine")
@RequiredArgsConstructor
@Slf4j
public class SkillEngineController {

    private final SkillEngineConfigService configService;
    private final SkillEngineInvoker skillEngineInvoker;
    private final SharedModelConfigResolver modelConfigResolver;
    private final SharedModelConfigStore sharedModelConfigStore;
    private final AiModelConfigSyncStateService syncStateService;

    @GetMapping("/config")
    public ResponseEntity<Map<String, Object>> getConfig() {
        Map<String, Object> resp = new LinkedHashMap<>();
        resp.put("success", true);
        resp.put("config", configView(configService.get()));
        return ResponseEntity.ok(resp);
    }

    @PutMapping("/config")
    public ResponseEntity<Map<String, Object>> updateConfig(
            @RequestBody SkillEngineConfigService.SkillEngineConfigUpdate body) {
        Map<String, Object> resp = new LinkedHashMap<>();
        try {
            SkillEngineConfig saved = configService.update(body);
            resp.put("success", true);
            resp.put("message", "技能引擎配置已更新");
            resp.put("config", configView(saved));
            return ResponseEntity.ok(resp);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, e.getMessage(), null));
        }
    }

    /** 连通性测试：按当前 skillModelSource 走统一解析链（SHARED=共享键，DEDICATED=独立配置）；
     * 可临时传入 endpoint/apiKey/model/protocol 覆盖（不落库），用于保存前验证。 */
    @PostMapping("/test")
    public ResponseEntity<Map<String, Object>> testConnection(
            @RequestBody(required = false) TestRequest body) {
        Map<String, Object> resp = new LinkedHashMap<>();
        SharedModelConfig resolved = modelConfigResolver.resolve(null);
        if (body != null) {
            if (StringUtils.hasText(body.getProtocol())) {
                LlmProtocol protocol = LlmProtocol.parse(body.getProtocol().trim(), null);
                if (protocol == null) {
                    return ResponseEntity.badRequest().body(
                            errorBody(ErrorCode.SHARED_PROVIDER_UNSUPPORTED.getCode(),
                                    "protocol 非法: " + body.getProtocol()));
                }
                resolved.setProtocol(protocol);
            }
            if (StringUtils.hasText(body.getEndpoint())) {
                resolved.setEndpoint(body.getEndpoint().trim());
            }
            if (StringUtils.hasText(body.getModel())) {
                resolved.setModel(body.getModel().trim());
            }
            if (StringUtils.hasText(body.getApiKey())) {
                resolved.setApiKey(body.getApiKey().trim());
                resolved.setApiKeyConfigured(true);
            }
            if (StringUtils.hasText(resolved.getEndpoint()) && StringUtils.hasText(resolved.getModel())
                    && resolved.getProtocol() != null) {
                resolved.setOk(true);
                resolved.setMessage("");
            }
        }
        if (!resolved.isOk()) {
            Map<String, Object> error = errorBody(
                    resolved.getErrorCode() != null ? resolved.getErrorCode()
                            : ErrorCode.ENGINE_NOT_CONFIGURED.getCode(),
                    resolved.getMessage());
            error.put("message", resolved.getMessage());
            return ResponseEntity.badRequest().body(error);
        }
        SkillEngineInvoker.EngineStreamOutcome outcome = skillEngineInvoker.testConnection(resolved);
        boolean ok = outcome.getError() == null;
        String message = ok
                ? String.format("连通成功（%s · %s · 模型 %s，返回 %d 字符）",
                        resolved.getSource(), resolved.getProtocol(), outcome.getModel(),
                        outcome.getFullAnswer() == null ? 0 : outcome.getFullAnswer().length())
                : outcome.getError();
        configService.recordTest(ok, message);
        resp.put("success", ok);
        resp.put("message", message);
        resp.put("modelSource", resolved.getSource());
        resp.put("answerPreview", outcome.getFullAnswer() == null ? "" : outcome.getFullAnswer());
        return ResponseEntity.ok(resp);
    }

    /**
     * 模型解析预览（掩码，不回明文 Key）：按当前 skillModelSource 展示共享/独立来源的
     * 协议、端点、模型与就绪状态，供设置页「SHARED 解析结果预览」与排障使用。
     */
    @GetMapping("/resolved")
    public ResponseEntity<Map<String, Object>> resolvedPreview() {
        Map<String, Object> resp = new LinkedHashMap<>();
        SharedModelConfig resolved = modelConfigResolver.resolve(null);
        resp.put("success", true);
        resp.put("resolved", resolvedView(resolved));
        return ResponseEntity.ok(resp);
    }

    private Map<String, Object> resolvedView(SharedModelConfig resolved) {
        Map<String, Object> view = new LinkedHashMap<>();
        view.put("ok", resolved.isOk());
        view.put("message", resolved.getMessage());
        view.put("source", resolved.getSource());
        view.put("providerId", resolved.getProviderId());
        view.put("errorCode", resolved.getErrorCode());
        view.put("providerCheck", resolved.getProviderCheck());
        view.put("protocol", resolved.getProtocol() != null ? resolved.getProtocol().name() : "");
        view.put("providerAlias", resolved.getProviderAlias());
        view.put("endpoint", resolved.getEndpoint());
        view.put("apiKeyConfigured", resolved.isApiKeyConfigured());
        view.put("model", resolved.getModel());
        view.put("ready", resolved.isOk());
        return view;
    }

    /** 模型列表：仅 OpenAI 兼容协议支持 GET /models（按当前来源解析链取端点与凭据）；其余协议返回提示。 */
    @GetMapping("/models")
    public ResponseEntity<Map<String, Object>> listModels() {
        Map<String, Object> resp = new LinkedHashMap<>();
        SharedModelConfig resolved = modelConfigResolver.resolve(null);
        LlmProtocol protocol = resolved.getProtocol();
        if (protocol != LlmProtocol.OPENAI_COMPATIBLE) {
            return ResponseEntity.ok(ErrorResponses.toHttpBody(
                    ErrorCode.SHARED_PROVIDER_UNSUPPORTED,
                    (protocol != null ? protocol.name() : "未配置")
                            + " 协议暂不支持自动拉取模型列表，请手动填写模型名",
                    null));
        }
        if (!StringUtils.hasText(resolved.getEndpoint())) {
            return ResponseEntity.status(ErrorCode.SHARED_ENDPOINT_MISSING.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.SHARED_ENDPOINT_MISSING, "请先配置 endpoint", null));
        }
        try {
            String base = resolved.getEndpoint().trim();
            while (base.endsWith("/")) {
                base = base.substring(0, base.length() - 1);
            }
            String url = base.endsWith("/models") ? base : base + "/models";
            HttpURLConnection connection = (HttpURLConnection) new URL(url).openConnection();
            connection.setRequestMethod("GET");
            connection.setConnectTimeout(10_000);
            connection.setReadTimeout(30_000);
            String apiKey = resolved.getApiKey();
            if (StringUtils.hasText(apiKey)) {
                connection.setRequestProperty("Authorization", "Bearer " + apiKey);
            }
            int status = connection.getResponseCode();
            InputStream stream = status >= 200 && status < 300
                    ? connection.getInputStream() : connection.getErrorStream();
            StringBuilder text = new StringBuilder();
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(stream, StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    text.append(line);
                }
            }
            if (status < 200 || status >= 300) {
                return ResponseEntity.ok(ErrorResponses.toHttpBody(
                        ErrorCode.BAD_GATEWAY,
                        "拉取模型列表失败 HTTP " + status + ": " + text,
                        null));
            }
            List<String> models = new ArrayList<>();
            JSONObject json = JSONObject.parseObject(text.toString());
            JSONArray data = json != null ? json.getJSONArray("data") : null;
            if (data != null) {
                for (Object item : data) {
                    if (item instanceof JSONObject) {
                        String id = ((JSONObject) item).getString("id");
                        if (id != null && !id.isEmpty()) {
                            models.add(id);
                        }
                    }
                }
            }
            resp.put("success", true);
            resp.put("models", models);
            return ResponseEntity.ok(resp);
        } catch (Exception e) {
            log.warn("拉取模型列表失败: {}", e.getMessage());
            return ResponseEntity.ok(ErrorResponses.toHttpBody(
                    ErrorCode.INTERNAL_ERROR,
                    "拉取模型列表失败: " + e.getMessage(),
                    null));
        }
    }

    private Map<String, Object> configView(SkillEngineConfig config) {
        Map<String, Object> view = new LinkedHashMap<>();
        view.put("skillMode", config.getSkillMode());
        view.put("skillModeLabel", AuditSkillMode.parse(config.getSkillMode(), AuditSkillMode.DIFY).getLabel());
        String source = config.getSkillModelSource() == null ? "SHARED" : config.getSkillModelSource();
        view.put("skillModelSource", source);
        view.put("skillProtocol", config.getSkillProtocol());
        view.put("skillEndpoint", config.getSkillEndpoint());
        boolean hasKey = StringUtils.hasText(config.getSkillApiKeyEncrypted());
        view.put("apiKeyConfigured", hasKey);
        view.put("apiKeyMasked", hasKey ? "********" : "");
        view.put("skillModel", config.getSkillModel());
        view.put("skillTemperature", config.getSkillTemperature());
        view.put("skillMaxTokens", config.getSkillMaxTokens());
        view.put("skillGrayProjectIdsCsv", config.getSkillGrayProjectIdsCsv());
        // §7.7 就绪态与真实调用同源：SHARED 走解析链；DEDICATED 用本页配置判定
        SharedModelConfig resolved = modelConfigResolver.resolve(null);
        view.put("ready", resolved.isOk());
        view.put("readyMessage", resolved.isOk() ? "" : resolved.getMessage());
        view.put("readyErrorCode", resolved.isOk() ? null : resolved.getErrorCode());
        view.put("resolvedProtocol", resolved.isOk() && resolved.getProtocol() != null
                ? resolved.getProtocol().name() : null);
        view.put("resolvedEndpoint", resolved.isOk() ? maskEndpoint(resolved.getEndpoint()) : null);
        view.put("resolvedModel", resolved.isOk() ? resolved.getModel() : null);
        view.put("resolvedProviderId", resolved.isOk() ? resolved.getProviderId() : null);
        view.put("credentialsConfigured", resolved.isOk() ? resolved.isApiKeyConfigured()
                : (SkillEngineConfigService.SOURCE_DEDICATED.equals(source) && hasKey));
        view.put("sharedKeysPresent", sharedModelConfigStore.sharedKeysPresent());
        try {
            view.put("difySyncStatus", syncStateService.currentStatus());
        } catch (Exception e) {
            view.put("difySyncStatus", null);
        }
        view.put("batchModelOverrideHint",
                SkillEngineConfigService.SOURCE_DEDICATED.equals(source)
                        ? "当前为独立配置：审计页批次模型选择不生效，实际以本页模型名为准"
                        : null);
        view.put("testStatus", config.getTestStatus());
        view.put("testMessage", config.getTestMessage());
        view.put("testAt", config.getTestAt());
        return view;
    }

    /** 端点脱敏（§7.7：后端统一脱敏，前端不得自行决定）：仅保留 scheme://host[:port]。 */
    private static String maskEndpoint(String endpoint) {
        if (endpoint == null || endpoint.trim().isEmpty()) {
            return null;
        }
        try {
            java.net.URL url = new java.net.URL(endpoint.trim());
            int port = url.getPort();
            return url.getProtocol() + "://" + url.getHost() + (port > 0 ? ":" + port : "");
        } catch (Exception e) {
            int slash = endpoint.indexOf("://");
            return slash > 0 ? endpoint.substring(0, slash) + "://" + maskHost(endpoint.substring(slash + 3)) : "configured";
        }
    }

    private static String maskHost(String rest) {
        int cut = rest.indexOf('/');
        return cut > 0 ? rest.substring(0, cut) : rest;
    }

    /** §7.8 / errors-and-conventions：统一失败体。 */
    private static Map<String, Object> errorBody(String errorCode, String message) {
        ErrorCode known = ErrorCode.fromCodeOrNull(errorCode);
        if (known != null) {
            return ErrorResponses.toHttpBody(known, message, null);
        }
        Map<String, Object> body = ErrorResponses.ofWire(
                errorCode != null ? errorCode : ErrorCode.ENGINE_NOT_CONFIGURED.getCode(),
                message, null, null);
        ErrorResponses.takeHttpStatus(body);
        return body;
    }

    public static class TestRequest {
        private String protocol;
        private String endpoint;
        private String apiKey;
        private String model;

        public String getProtocol() {
            return protocol;
        }

        public void setProtocol(String protocol) {
            this.protocol = protocol;
        }

        public String getEndpoint() {
            return endpoint;
        }

        public void setEndpoint(String endpoint) {
            this.endpoint = endpoint;
        }

        public String getApiKey() {
            return apiKey;
        }

        public void setApiKey(String apiKey) {
            this.apiKey = apiKey;
        }

        public String getModel() {
            return model;
        }

        public void setModel(String model) {
            this.model = model;
        }
    }
}
