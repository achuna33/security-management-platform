package com.codeaudit.code_audit_backend.service.aiprovider;

import com.codeaudit.code_audit_backend.audit.ai.engine.LlmProtocol;
import com.codeaudit.code_audit_backend.audit.ai.engine.SharedModelConfig;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker;
import com.codeaudit.code_audit_backend.dto.AiProviderEntryDTO;
import com.codeaudit.code_audit_backend.dto.AiProviderEntryUpsertDTO;
import com.codeaudit.code_audit_backend.dto.AiProviderTestDraftDTO;
import com.codeaudit.code_audit_backend.dto.AiPurposeBindingDTO;
import com.codeaudit.code_audit_backend.dto.AiPurposeBindingUpsertDTO;
import com.codeaudit.code_audit_backend.entity.AiProviderEntry;
import com.codeaudit.code_audit_backend.entity.AiPurposeBinding;
import com.codeaudit.code_audit_backend.repository.AiProviderEntryRepository;
import com.codeaudit.code_audit_backend.repository.AiPurposeBindingRepository;
import com.codeaudit.code_audit_backend.security.SecurityAgentSecretCipher;
import com.codeaudit.code_audit_backend.utils.LogUtils;
import com.codeaudit.code_audit_backend.utils.MaskingUtil;
import com.codeaudit.common.error.ErrorCode;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * 模型注册表服务（§3.1）：条目/绑定 CRUD、服务端测试连接、变更审计日志。
 * 注册表为 AI 上游模型四元组的唯一权威写入口（ADR-3）；旧入口写转发到这里。
 */
@Service
@Slf4j
@RequiredArgsConstructor
public class AiProviderRegistryService {

    private final AiProviderEntryRepository entryRepository;
    private final AiPurposeBindingRepository bindingRepository;
    private final SecurityAgentSecretCipher secretCipher;
    private final SkillEngineInvoker skillEngineInvoker;

    // -------------------- 条目 --------------------

    @Transactional(readOnly = true)
    public List<AiProviderEntryDTO> listEntries() {
        Map<Long, List<String>> usage = usageByEntry();
        return entryRepository.findAll().stream()
                .map(entry -> toDto(entry, usage.getOrDefault(entry.getId(), new ArrayList<>())))
                .collect(Collectors.toList());
    }

    @Transactional(readOnly = true)
    public AiProviderEntryDTO getEntry(Long id) {
        AiProviderEntry entry = requireEntry(id);
        return toDto(entry, purposesOf(entry.getId()));
    }

    @Transactional
    public AiProviderEntryDTO createEntry(AiProviderEntryUpsertDTO upsert) {
        if (upsert == null || !StringUtils.hasText(upsert.getEntryName())) {
            throw new IllegalArgumentException("条目名称不能为空");
        }
        LlmProtocol protocol = requireProtocol(upsert.getProtocol());
        String entryName = upsert.getEntryName().trim();
        if (entryRepository.existsByEntryName(entryName)) {
            throw new IllegalArgumentException("条目名称已存在: " + entryName
                    + "（" + ErrorCode.AI_PROVIDER_ENTRY_NAME_DUPLICATED.getCode() + "）");
        }
        AiProviderEntry entry = new AiProviderEntry();
        entry.setEntryName(entryName);
        entry.setProtocol(protocol.name());
        entry.setProviderAlias(upsert.getProviderAlias() != null ? upsert.getProviderAlias().trim() : "");
        entry.setEndpoint(requireEndpoint(upsert.getEndpoint()));
        applyApiKey(entry, upsert.getApiKey(), Boolean.TRUE.equals(upsert.getClearApiKey()));
        if (upsert.getEnabled() != null) {
            entry.setEnabled(upsert.getEnabled());
        }
        AiProviderEntry saved = entryRepository.save(entry);
        LogUtils.logAudit("AI_PROVIDER_ENTRY_CREATE",
                "entryId=" + saved.getId() + " name=" + saved.getEntryName()
                        + " protocol=" + saved.getProtocol() + " endpoint=" + saved.getEndpoint());
        return toDto(saved, new ArrayList<>());
    }

    @Transactional
    public AiProviderEntryDTO updateEntry(Long id, AiProviderEntryUpsertDTO upsert) {
        AiProviderEntry entry = requireEntry(id);
        if (upsert == null) {
            throw new IllegalArgumentException("请求体不能为空");
        }
        if (StringUtils.hasText(upsert.getEntryName())) {
            String entryName = upsert.getEntryName().trim();
            if (entryRepository.existsByEntryNameAndIdNot(entryName, id)) {
                throw new IllegalArgumentException("条目名称已存在: " + entryName
                        + "（" + ErrorCode.AI_PROVIDER_ENTRY_NAME_DUPLICATED.getCode() + "）");
            }
            entry.setEntryName(entryName);
        }
        if (upsert.getProtocol() != null) {
            entry.setProtocol(requireProtocol(upsert.getProtocol()).name());
        }
        if (upsert.getProviderAlias() != null) {
            entry.setProviderAlias(upsert.getProviderAlias().trim());
        }
        if (upsert.getEndpoint() != null && StringUtils.hasText(upsert.getEndpoint())) {
            entry.setEndpoint(upsert.getEndpoint().trim());
        }
        applyApiKey(entry, upsert.getApiKey(), Boolean.TRUE.equals(upsert.getClearApiKey()));
        if (upsert.getEnabled() != null) {
            entry.setEnabled(upsert.getEnabled());
        }
        AiProviderEntry saved = entryRepository.save(entry);
        List<String> purposes = purposesOf(id);
        LogUtils.logAudit("AI_PROVIDER_ENTRY_UPDATE",
                "entryId=" + saved.getId() + " name=" + saved.getEntryName()
                        + " apiKeyUpdated=" + StringUtils.hasText(upsert.getApiKey())
                        + " apiKeyCleared=" + Boolean.TRUE.equals(upsert.getClearApiKey())
                        + " affectedPurposes=" + purposes);
        return toDto(saved, purposes);
    }

    @Transactional
    public void deleteEntry(Long id) {
        AiProviderEntry entry = requireEntry(id);
        List<String> purposes = purposesOf(id);
        if (!purposes.isEmpty()) {
            throw new IllegalArgumentException("条目「" + entry.getEntryName() + "」仍被用途绑定引用（"
                    + String.join("、", purposes) + "），请先在用途分配中解除（"
                    + ErrorCode.AI_PROVIDER_ENTRY_IN_USE.getCode() + "）");
        }
        entryRepository.delete(entry);
        LogUtils.logAudit("AI_PROVIDER_ENTRY_DELETE", "entryId=" + id + " name=" + entry.getEntryName());
    }

    /** 明文查看已存密钥（SUPER_ADMIN 专属通道）：解密回显，每次查看落审计日志。 */
    @Transactional(readOnly = true)
    public Map<String, Object> revealApiKey(Long id) {
        AiProviderEntry entry = requireEntry(id);
        Map<String, Object> result = new LinkedHashMap<>();
        if (!StringUtils.hasText(entry.getApiKeyEncrypted())) {
            result.put("apiKeyConfigured", false);
            result.put("apiKey", "");
            return result;
        }
        String apiKey;
        try {
            apiKey = secretCipher.decrypt(entry.getApiKeyEncrypted());
        } catch (Exception e) {
            throw new IllegalArgumentException("密钥解密失败，请重新保存 API Key");
        }
        result.put("apiKeyConfigured", true);
        result.put("apiKey", apiKey);
        LogUtils.logAudit("AI_PROVIDER_KEY_REVEAL", "entryId=" + id + " name=" + entry.getEntryName());
        return result;
    }

    /** 服务端测试连接：条目四元组 + 首个引用用途的模型名（无绑定时需显式传模型名）。 */
    @Transactional
    public Map<String, Object> testEntry(Long id, String overrideModel) {
        AiProviderEntry entry = requireEntry(id);
        String model = StringUtils.hasText(overrideModel) ? overrideModel.trim() : firstBoundModel(id);
        Map<String, Object> result = new LinkedHashMap<>();
        if (!StringUtils.hasText(model)) {
            result.put("success", false);
            result.put("message", "该条目尚无绑定用途，请提供测试用模型名");
            return result;
        }
        LlmProtocol protocol = LlmProtocol.parse(entry.getProtocol(), LlmProtocol.OPENAI_COMPATIBLE);
        SharedModelConfig probe = new SharedModelConfig();
        probe.setOk(true);
        probe.setSource("ENTRY_TEST");
        probe.setProtocol(protocol);
        probe.setEndpoint(entry.getEndpoint());
        probe.setModel(model);
        if (StringUtils.hasText(entry.getApiKeyEncrypted())) {
            try {
                probe.setApiKey(secretCipher.decrypt(entry.getApiKeyEncrypted()));
                probe.setApiKeyConfigured(true);
            } catch (Exception e) {
                probe.setApiKey("");
                probe.setApiKeyConfigured(false);
            }
        }
        long startedAt = System.currentTimeMillis();
        SkillEngineInvoker.EngineStreamOutcome outcome = skillEngineInvoker.testConnection(probe);
        long latencyMs = System.currentTimeMillis() - startedAt;
        boolean success = outcome != null && outcome.getError() == null;
        entry.setLastTestStatus(success ? "SUCCESS" : "FAILED");
        entry.setLastTestMessage(success ? "连接成功" : (outcome != null && outcome.getError() != null
                ? outcome.getError() : "探测无响应"));
        entry.setLastTestAt(new Date());
        entryRepository.save(entry);
        result.put("success", success);
        result.put("message", entry.getLastTestMessage());
        result.put("latencyMs", latencyMs);
        result.put("model", model);
        LogUtils.logAudit("AI_PROVIDER_ENTRY_TEST",
                "entryId=" + id + " success=" + success + " model=" + model + " latencyMs=" + latencyMs);
        return result;
    }

    /** 配置草稿试连（不落库、不改写已存条目的最近测试状态）：
     *  密钥取草稿值，为空且带 entryId 时回退已存密钥（对应编辑弹窗「留空不修改」语义）。 */
    @Transactional(readOnly = true)
    public Map<String, Object> testDraft(AiProviderTestDraftDTO draft) {
        if (draft == null) {
            throw new IllegalArgumentException("请求体不能为空");
        }
        LlmProtocol protocol = requireProtocol(draft.getProtocol());
        String endpoint = requireEndpoint(draft.getEndpoint());
        String model = StringUtils.hasText(draft.getModel()) ? draft.getModel().trim() : null;
        Map<String, Object> result = new LinkedHashMap<>();
        if (model == null) {
            result.put("success", false);
            result.put("message", "请提供测试用模型名");
            return result;
        }
        String apiKey = resolveDraftApiKey(draft);
        SharedModelConfig probe = new SharedModelConfig();
        probe.setOk(true);
        probe.setSource("DRAFT_TEST");
        probe.setProtocol(protocol);
        probe.setEndpoint(endpoint);
        probe.setModel(model);
        probe.setApiKey(apiKey);
        probe.setApiKeyConfigured(StringUtils.hasText(apiKey));
        long startedAt = System.currentTimeMillis();
        SkillEngineInvoker.EngineStreamOutcome outcome = skillEngineInvoker.testConnection(probe);
        long latencyMs = System.currentTimeMillis() - startedAt;
        boolean success = outcome != null && outcome.getError() == null;
        result.put("success", success);
        result.put("message", success ? "连接成功" : (outcome != null && outcome.getError() != null
                ? outcome.getError() : "探测无响应"));
        result.put("latencyMs", latencyMs);
        result.put("model", model);
        LogUtils.logAudit("AI_PROVIDER_DRAFT_TEST",
                "entryId=" + draft.getEntryId() + " protocol=" + protocol.name()
                        + " success=" + success + " model=" + model + " latencyMs=" + latencyMs);
        return result;
    }

    /** 配置草稿拉取模型列表（不落库）：OpenAI 兼容/Anthropic 走各自 GET models，
     *  DashScope 原生 endpoint 推导 compatible-mode 地址；密钥解析口径与 testDraft 一致。 */
    @Transactional(readOnly = true)
    public Map<String, Object> listDraftModels(AiProviderTestDraftDTO draft) {
        if (draft == null) {
            throw new IllegalArgumentException("请求体不能为空");
        }
        LlmProtocol protocol = requireProtocol(draft.getProtocol());
        String endpoint = requireEndpoint(draft.getEndpoint());
        return fetchModelsResult(protocol, endpoint, resolveDraftApiKey(draft),
                "AI_PROVIDER_DRAFT_MODELS", "entryId=" + draft.getEntryId());
    }

    /** 按已存条目拉取模型列表（总览页用途绑定弹窗用）：协议/Endpoint/密钥全部服务端解析，不落库。 */
    @Transactional(readOnly = true)
    public Map<String, Object> listEntryModels(Long id) {
        AiProviderEntry entry = requireEntry(id);
        LlmProtocol protocol = LlmProtocol.parse(entry.getProtocol(), LlmProtocol.OPENAI_COMPATIBLE);
        String apiKey = "";
        if (StringUtils.hasText(entry.getApiKeyEncrypted())) {
            try {
                apiKey = secretCipher.decrypt(entry.getApiKeyEncrypted());
            } catch (Exception e) {
                apiKey = "";
            }
        }
        return fetchModelsResult(protocol, entry.getEndpoint(), apiKey,
                "AI_PROVIDER_ENTRY_MODELS", "entryId=" + id);
    }

    /** 拉取并组装模型列表结果（draft/entry 两个入口共用）。 */
    private Map<String, Object> fetchModelsResult(LlmProtocol protocol, String endpoint,
                                                  String apiKey, String auditAction, String auditSubject) {
        Map<String, Object> result = new LinkedHashMap<>();
        String modelsUrl = draftModelsUrl(protocol, endpoint);
        if (modelsUrl == null) {
            result.put("success", false);
            result.put("message", "该协议暂不支持自动拉取模型列表，请手动填写模型名");
            return result;
        }
        List<String> models = new ArrayList<>();
        Exception failure = null;
        try {
            models = fetchModelsViaHttp(modelsUrl, protocol, apiKey);
        } catch (Exception e) {
            failure = e;
        }
        result.put("success", failure == null);
        if (failure == null) {
            result.put("models", models);
            result.put("count", models.size());
        } else {
            result.put("message", "拉取模型列表失败：" + failure.getMessage());
        }
        LogUtils.logAudit(auditAction, auditSubject + " protocol=" + protocol.name()
                + " success=" + (failure == null) + " count=" + models.size());
        return result;
    }

    /** GET {modelsUrl} 并解析 OpenAI 形态的 data[].id；失败时抛带原因的异常。 */
    private List<String> fetchModelsViaHttp(String modelsUrl, LlmProtocol protocol, String apiKey) throws Exception {
        java.net.HttpURLConnection connection =
                (java.net.HttpURLConnection) new java.net.URL(modelsUrl).openConnection();
        connection.setRequestMethod("GET");
        connection.setConnectTimeout(10_000);
        connection.setReadTimeout(15_000);
        connection.setRequestProperty("Accept", "application/json");
        if (protocol == LlmProtocol.ANTHROPIC) {
            if (StringUtils.hasText(apiKey)) {
                connection.setRequestProperty("x-api-key", apiKey);
            }
            connection.setRequestProperty("anthropic-version", "2023-06-01");
        } else if (StringUtils.hasText(apiKey)) {
            connection.setRequestProperty("Authorization", "Bearer " + apiKey);
        }
        int status = connection.getResponseCode();
        String body = status >= 200 && status < 300
                ? readAll(connection.getInputStream())
                : readAll(connection.getErrorStream());
        if (status < 200 || status >= 300) {
            throw new IllegalStateException("HTTP " + status + " " + abbreviate(body, 200));
        }
        com.alibaba.fastjson2.JSONObject json = com.alibaba.fastjson2.JSON.parseObject(body);
        com.alibaba.fastjson2.JSONArray data = json != null ? json.getJSONArray("data") : null;
        List<String> models = new ArrayList<>();
        if (data != null) {
            for (Object item : data) {
                if (item instanceof com.alibaba.fastjson2.JSONObject) {
                    String id = ((com.alibaba.fastjson2.JSONObject) item).getString("id");
                    if (StringUtils.hasText(id)) {
                        models.add(id.trim());
                    }
                }
            }
        }
        if (models.isEmpty()) {
            throw new IllegalStateException("响应中没有可识别的模型条目");
        }
        return models;
    }

    /** 密钥解析：草稿值优先，为空且带 entryId 时回退已存密钥（与 testDraft 同口径）。 */
    private String resolveDraftApiKey(AiProviderTestDraftDTO draft) {
        if (StringUtils.hasText(draft.getApiKey())) {
            return draft.getApiKey().trim();
        }
        if (draft.getEntryId() != null) {
            AiProviderEntry entry = entryRepository.findById(draft.getEntryId()).orElse(null);
            if (entry != null && StringUtils.hasText(entry.getApiKeyEncrypted())) {
                try {
                    return secretCipher.decrypt(entry.getApiKeyEncrypted());
                } catch (Exception e) {
                    return "";
                }
            }
        }
        return "";
    }

    private String draftModelsUrl(LlmProtocol protocol, String endpoint) {
        try {
            switch (protocol) {
                case OPENAI_COMPATIBLE:
                    return com.codeaudit.code_audit_backend.audit.ai.engine.client
                            .LlmEndpointResolver.modelsUrl(endpoint);
                case ANTHROPIC: {
                    String messagesUrl = com.codeaudit.code_audit_backend.audit.ai.engine.client
                            .LlmEndpointResolver.resolve(protocol, endpoint);
                    return messagesUrl.endsWith("/messages")
                            ? messagesUrl.substring(0, messagesUrl.length() - "/messages".length()) + "/models"
                            : null;
                }
                case DASHSCOPE: {
                    java.net.URI uri = java.net.URI.create(endpoint.trim());
                    String host = uri.getHost();
                    if (!StringUtils.hasText(host)) {
                        return null;
                    }
                    return (uri.getScheme() != null ? uri.getScheme() : "https") + "://" + host
                            + "/compatible-mode/v1/models";
                }
                default:
                    return null;
            }
        } catch (Exception e) {
            return null;
        }
    }

    private String readAll(java.io.InputStream stream) throws java.io.IOException {
        if (stream == null) {
            return "";
        }
        java.io.ByteArrayOutputStream buffer = new java.io.ByteArrayOutputStream();
        byte[] chunk = new byte[4096];
        int read;
        while ((read = stream.read(chunk)) >= 0) {
            buffer.write(chunk, 0, read);
            if (buffer.size() > 1_000_000) {
                break;
            }
        }
        return new String(buffer.toByteArray(), java.nio.charset.StandardCharsets.UTF_8);
    }

    private String abbreviate(String text, int max) {
        if (text == null) {
            return "";
        }
        String compact = text.replaceAll("\\s+", " ").trim();
        return compact.length() <= max ? compact : compact.substring(0, max) + "…";
    }

    // -------------------- 绑定 --------------------

    @Transactional(readOnly = true)
    public List<AiPurposeBindingDTO> listBindings() {
        Map<Long, AiProviderEntry> entries = entryRepository.findAll().stream()
                .collect(Collectors.toMap(AiProviderEntry::getId, e -> e));
        List<AiPurposeBindingDTO> result = new ArrayList<>();
        for (AiPurpose purpose : AiPurpose.all()) {
            AiPurposeBinding binding = bindingRepository.findById(purpose.name()).orElse(null);
            result.add(toBindingDto(purpose, binding, entries));
        }
        return result;
    }

    @Transactional
    public AiPurposeBindingDTO updateBinding(String purposeText, AiPurposeBindingUpsertDTO upsert) {
        AiPurpose purpose = AiPurpose.parse(purposeText, null);
        if (purpose == null) {
            throw new IllegalArgumentException("未知用途: " + purposeText);
        }
        if (upsert == null || upsert.getEntryId() == null) {
            throw new IllegalArgumentException("entryId 不能为空");
        }
        if (!StringUtils.hasText(upsert.getModelName())) {
            throw new IllegalArgumentException("模型名不能为空");
        }
        AiProviderEntry entry = requireEntry(upsert.getEntryId());
        LlmProtocol protocol = requireProtocol(entry.getProtocol());
        if (!purpose.supports(protocol)) {
            throw new IllegalArgumentException(purpose.getLabel() + " 不支持协议 " + protocol.name()
                    + "（支持: " + purpose.getSupportedProtocols() + "）（"
                    + ErrorCode.AI_PROVIDER_PROTOCOL_UNSUPPORTED.getCode() + "）");
        }
        AiPurposeBinding binding = bindingRepository.findById(purpose.name()).orElse(new AiPurposeBinding());
        boolean created = binding.getPurpose() == null;
        binding.setPurpose(purpose.name());
        binding.setEntryId(entry.getId());
        binding.setModelName(upsert.getModelName().trim());
        if (upsert.getEnabled() != null) {
            binding.setEnabled(upsert.getEnabled());
        }
        binding.setUpdatedBy(LogUtils.resolveUsername());
        AiPurposeBinding saved = bindingRepository.save(binding);
        LogUtils.logAudit("AI_PURPOSE_BINDING_" + (created ? "CREATE" : "UPDATE"),
                "purpose=" + purpose + " entryId=" + entry.getId()
                        + " entryName=" + entry.getEntryName() + " model=" + saved.getModelName()
                        + " enabled=" + saved.getEnabled());
        Map<Long, AiProviderEntry> entries = new LinkedHashMap<>();
        entries.put(entry.getId(), entry);
        return toBindingDto(purpose, saved, entries);
    }

    /** 解除绑定（置空）：用途回到未配置态，解析快速失败并指路新页。 */
    @Transactional
    public AiPurposeBindingDTO clearBinding(String purposeText) {
        AiPurpose purpose = AiPurpose.parse(purposeText, null);
        if (purpose == null) {
            throw new IllegalArgumentException("未知用途: " + purposeText);
        }
        AiPurposeBinding binding = bindingRepository.findById(purpose.name()).orElse(null);
        if (binding != null) {
            bindingRepository.delete(binding);
            LogUtils.logAudit("AI_PURPOSE_BINDING_DELETE", "purpose=" + purpose);
        }
        return toBindingDto(purpose, null, new LinkedHashMap<>());
    }

    // -------------------- 适配层辅助（T3/T4 调用） --------------------

    /** 读取用途绑定的模型名（兼容层用；无绑定返回 null）。 */
    @Transactional(readOnly = true)
    public String boundModelName(AiPurpose purpose) {
        AiPurposeBinding binding = bindingRepository.findById(purpose.name()).orElse(null);
        return binding != null && Boolean.TRUE.equals(binding.getEnabled())
                ? binding.getModelName() : null;
    }

    /** 注册表是否已有任何条目（迁移完成标志；适配层据此决定注册表优先/旧键回退）。 */
    @Transactional(readOnly = true)
    public boolean hasAnyEntry() {
        return entryRepository.count() > 0;
    }

    // -------------------- 内部 --------------------

    private AiProviderEntry requireEntry(Long id) {
        if (id == null) {
            throw new IllegalArgumentException("条目 id 不能为空");
        }
        return entryRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("模型条目不存在: " + id));
    }

    private LlmProtocol requireProtocol(String protocolText) {
        LlmProtocol protocol = LlmProtocol.parse(protocolText, null);
        if (protocol == null) {
            throw new IllegalArgumentException("协议非法（OPENAI_COMPATIBLE/DASHSCOPE/ANTHROPIC）: " + protocolText);
        }
        return protocol;
    }

    private String requireEndpoint(String endpoint) {
        if (!StringUtils.hasText(endpoint)) {
            throw new IllegalArgumentException("服务端点（Endpoint）不能为空");
        }
        return endpoint.trim();
    }

    private void applyApiKey(AiProviderEntry entry, String apiKey, boolean clear) {
        if (clear) {
            entry.setApiKeyEncrypted(null);
            return;
        }
        if (StringUtils.hasText(apiKey)) {
            entry.setApiKeyEncrypted(secretCipher.encrypt(apiKey.trim()));
        }
    }

    private Map<Long, List<String>> usageByEntry() {
        Map<Long, List<String>> usage = new LinkedHashMap<>();
        for (AiPurposeBinding binding : bindingRepository.findAll()) {
            usage.computeIfAbsent(binding.getEntryId(), k -> new ArrayList<>()).add(binding.getPurpose());
        }
        return usage;
    }

    private List<String> purposesOf(Long entryId) {
        return bindingRepository.findByEntryId(entryId).stream()
                .map(AiPurposeBinding::getPurpose)
                .collect(Collectors.toList());
    }

    private String firstBoundModel(Long entryId) {
        return bindingRepository.findByEntryId(entryId).stream()
                .filter(b -> Boolean.TRUE.equals(b.getEnabled()))
                .filter(b -> StringUtils.hasText(b.getModelName()))
                .map(AiPurposeBinding::getModelName)
                .findFirst().orElse(null);
    }

    private AiProviderEntryDTO toDto(AiProviderEntry entry, List<String> boundPurposes) {
        AiProviderEntryDTO dto = new AiProviderEntryDTO();
        dto.setId(entry.getId());
        dto.setEntryName(entry.getEntryName());
        dto.setProtocol(entry.getProtocol());
        LlmProtocol protocol = LlmProtocol.parse(entry.getProtocol(), null);
        dto.setProtocolLabel(protocol != null ? protocol.getLabel() : entry.getProtocol());
        dto.setProviderAlias(entry.getProviderAlias());
        dto.setEndpoint(entry.getEndpoint());
        boolean keyConfigured = StringUtils.hasText(entry.getApiKeyEncrypted());
        dto.setApiKeyConfigured(keyConfigured);
        dto.setApiKeyMasked("");
        if (keyConfigured) {
            try {
                dto.setApiKeyMasked(MaskingUtil.mask(secretCipher.decrypt(entry.getApiKeyEncrypted())));
            } catch (Exception e) {
                dto.setApiKeyMasked("（凭据已失效，请重新保存）");
            }
        }
        dto.setEnabled(Boolean.TRUE.equals(entry.getEnabled()));
        dto.setLastTestStatus(entry.getLastTestStatus());
        dto.setLastTestMessage(entry.getLastTestMessage());
        dto.setLastTestAt(entry.getLastTestAt());
        dto.setCreatedAt(entry.getCreatedAt());
        dto.setUpdatedAt(entry.getUpdatedAt());
        dto.setBoundPurposes(boundPurposes);
        return dto;
    }

    private AiPurposeBindingDTO toBindingDto(AiPurpose purpose, AiPurposeBinding binding,
                                             Map<Long, AiProviderEntry> entries) {
        AiPurposeBindingDTO dto = new AiPurposeBindingDTO();
        dto.setPurpose(purpose.name());
        dto.setPurposeLabel(purpose.getLabel());
        if (binding == null) {
            dto.setModelName("");
            dto.setEnabled(false);
            return dto;
        }
        dto.setEntryId(binding.getEntryId());
        dto.setModelName(binding.getModelName());
        dto.setEnabled(Boolean.TRUE.equals(binding.getEnabled()));
        dto.setUpdatedAt(binding.getUpdatedAt());
        dto.setUpdatedBy(binding.getUpdatedBy());
        AiProviderEntry entry = binding.getEntryId() != null ? entries.get(binding.getEntryId()) : null;
        if (entry != null) {
            dto.setEntryName(entry.getEntryName());
            dto.setEntryProtocol(entry.getProtocol());
            LlmProtocol protocol = LlmProtocol.parse(entry.getProtocol(), null);
            dto.setEntryProtocolLabel(protocol != null ? protocol.getLabel() : entry.getProtocol());
            dto.setEntryEnabled(Boolean.TRUE.equals(entry.getEnabled()));
            dto.setProtocolSupported(purpose.supports(protocol));
        }
        return dto;
    }
}
