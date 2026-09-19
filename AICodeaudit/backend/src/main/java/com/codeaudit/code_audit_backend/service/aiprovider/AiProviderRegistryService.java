package com.codeaudit.code_audit_backend.service.aiprovider;

import com.codeaudit.code_audit_backend.audit.ai.engine.LlmProtocol;
import com.codeaudit.code_audit_backend.audit.ai.engine.SharedModelConfig;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker;
import com.codeaudit.code_audit_backend.dto.AiProviderEntryDTO;
import com.codeaudit.code_audit_backend.dto.AiProviderEntryUpsertDTO;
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
