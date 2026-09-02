package com.codeaudit.code_audit_backend.audit.ai.engine;

import com.codeaudit.code_audit_backend.entity.SkillEngineConfig;
import com.codeaudit.code_audit_backend.repository.SkillEngineConfigRepository;
import com.codeaudit.code_audit_backend.security.SecurityAgentSecretCipher;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.Collections;
import java.util.Date;
import java.util.HashSet;
import java.util.Set;

/**
 * 技能检测引擎配置服务：单例配置读写（apiKey 加密/掩码）+ 按项目解析生效 skillMode。
 * 启动缺省来自 @Value（ai.audit.skill-mode 等），DB 配置优先。
 */
@Service
@Slf4j
@RequiredArgsConstructor
public class SkillEngineConfigService {

    /** SKILL 模式模型来源：共享（复用 AI 模型配置页双写的中性键） */
    public static final String SOURCE_SHARED = "SHARED";
    /** SKILL 模式模型来源：独立（本表直连参数） */
    public static final String SOURCE_DEDICATED = "DEDICATED";

    private final SkillEngineConfigRepository repository;
    private final SecurityAgentSecretCipher secretCipher;

    @Value("${ai.audit.skill-mode:DIFY}")
    private String defaultSkillMode;

    @Value("${ai.audit.skill-mode-gray-project-ids:}")
    private String defaultGrayProjectIds;

    /** 读取单例配置（无则按启动缺省构造，不落库）。 */
    public SkillEngineConfig get() {
        SkillEngineConfig config = repository.findById(SkillEngineConfig.SINGLETON_ID).orElse(null);
        if (config != null) {
            return config;
        }
        SkillEngineConfig bootstrap = new SkillEngineConfig();
        bootstrap.setId(SkillEngineConfig.SINGLETON_ID);
        bootstrap.setSkillMode(AuditSkillMode.parse(defaultSkillMode, AuditSkillMode.DIFY).name());
        bootstrap.setSkillGrayProjectIdsCsv(defaultGrayProjectIds != null ? defaultGrayProjectIds : "");
        return bootstrap;
    }

    /** 更新配置；apiKey 非空则加密落库，空串保持原值，"__CLEAR__" 清除。 */
    public SkillEngineConfig update(SkillEngineConfigUpdate update) {
        SkillEngineConfig config = repository.findById(SkillEngineConfig.SINGLETON_ID).orElse(null);
        if (config == null) {
            config = new SkillEngineConfig();
            config.setId(SkillEngineConfig.SINGLETON_ID);
        }
        if (update.getSkillMode() != null) {
            AuditSkillMode mode = AuditSkillMode.parse(update.getSkillMode(), null);
            if (mode == null) {
                throw new IllegalArgumentException("skillMode 非法（DIFY/SKILL）: " + update.getSkillMode());
            }
            config.setSkillMode(mode.name());
        }
        if (update.getSkillModelSource() != null) {
            String source = update.getSkillModelSource().trim().toUpperCase();
            if (!SOURCE_SHARED.equals(source) && !SOURCE_DEDICATED.equals(source)) {
                throw new IllegalArgumentException("skillModelSource 非法（SHARED/DEDICATED）: "
                        + update.getSkillModelSource());
            }
            config.setSkillModelSource(source);
        }
        if (update.getSkillProtocol() != null) {
            LlmProtocol protocol = LlmProtocol.parse(update.getSkillProtocol(), null);
            if (protocol == null) {
                throw new IllegalArgumentException("skillProtocol 非法: " + update.getSkillProtocol());
            }
            config.setSkillProtocol(protocol.name());
        }
        if (update.getSkillEndpoint() != null) {
            config.setSkillEndpoint(update.getSkillEndpoint().trim());
        }
        if (update.getApiKey() != null) {
            String apiKey = update.getApiKey().trim();
            if ("__CLEAR__".equals(apiKey)) {
                config.setSkillApiKeyEncrypted("");
            } else if (!apiKey.isEmpty()) {
                config.setSkillApiKeyEncrypted(secretCipher.encrypt(apiKey));
            }
        }
        if (update.getSkillModel() != null) {
            config.setSkillModel(update.getSkillModel().trim());
        }
        if (update.getSkillTemperature() != null) {
            config.setSkillTemperature(Math.max(0d, Math.min(2d, update.getSkillTemperature())));
        }
        if (update.getSkillMaxTokens() != null) {
            config.setSkillMaxTokens(Math.max(0, update.getSkillMaxTokens()));
        }
        if (update.getSkillGrayProjectIdsCsv() != null) {
            config.setSkillGrayProjectIdsCsv(update.getSkillGrayProjectIdsCsv().trim());
        }
        // §5.4 切换校验：基于「请求 + 持久化值」合并后的最终配置；DEDICATED 时端点与模型必须齐备（拒绝保存）
        boolean finalDedicated = SOURCE_DEDICATED
                .equalsIgnoreCase(config.getSkillModelSource() == null ? "" : config.getSkillModelSource());
        if (finalDedicated && (!StringUtils.hasText(config.getSkillEndpoint())
                || !StringUtils.hasText(config.getSkillModel()))) {
            throw new IllegalArgumentException("独立配置需填写端点与模型名（DEDICATED_CONFIG_INCOMPLETE）");
        }
        SkillEngineConfig saved = repository.save(config);
        log.info("技能引擎配置已更新 skillMode={} source={} protocol={} model={} grayProjects={}",
                saved.getSkillMode(), saved.getSkillModelSource(), saved.getSkillProtocol(), saved.getSkillModel(),
                saved.getSkillGrayProjectIdsCsv());
        return saved;
    }

    /** 记录连通性测试结果。 */
    public void recordTest(boolean success, String message) {
        SkillEngineConfig config = repository.findById(SkillEngineConfig.SINGLETON_ID).orElse(null);
        if (config == null) {
            config = get();
        }
        config.setTestStatus(success ? "SUCCESS" : "FAILED");
        config.setTestMessage(message != null && message.length() > 1000
                ? message.substring(0, 1000) : (message != null ? message : ""));
        config.setTestAt(new Date());
        repository.save(config);
    }

    /** 按项目解析生效模式：全局 SKILL → SKILL；全局 DIFY 且项目在灰度名单 → SKILL；否则 DIFY。 */
    public AuditSkillMode resolveSkillMode(Long projectId) {
        SkillEngineConfig config = get();
        AuditSkillMode mode = AuditSkillMode.parse(config.getSkillMode(), AuditSkillMode.DIFY);
        if (mode == AuditSkillMode.SKILL) {
            return AuditSkillMode.SKILL;
        }
        if (projectId != null && grayProjectIds(config).contains(projectId)) {
            return AuditSkillMode.SKILL;
        }
        return AuditSkillMode.DIFY;
    }

    /** SKILL 模式是否具备直连条件（协议端点模型齐备）。 */
    public boolean isSkillEngineReady(SkillEngineConfig config) {
        return config != null
                && StringUtils.hasText(config.getSkillEndpoint())
                && StringUtils.hasText(config.getSkillModel());
    }

    /** 解密 API Key（仅直连调用/测试时使用）。 */
    public String decryptApiKey(SkillEngineConfig config) {
        if (config == null || !StringUtils.hasText(config.getSkillApiKeyEncrypted())) {
            return "";
        }
        try {
            return secretCipher.decrypt(config.getSkillApiKeyEncrypted());
        } catch (Exception e) {
            log.warn("技能引擎 API Key 解密失败: {}", e.getMessage());
            return "";
        }
    }

    /** 测试连通性时对临时传入的明文 Key 加密（不落库，走统一加解密链路）。 */
    public String getEncryptedForTest(String plaintextApiKey) {
        return secretCipher.encrypt(plaintextApiKey);
    }

    public Set<Long> grayProjectIds(SkillEngineConfig config) {
        if (config == null || !StringUtils.hasText(config.getSkillGrayProjectIdsCsv())) {
            return Collections.emptySet();
        }
        Set<Long> ids = new HashSet<>();
        for (String part : config.getSkillGrayProjectIdsCsv().split(",")) {
            try {
                ids.add(Long.parseLong(part.trim()));
            } catch (Exception ignored) {
                // 非数字片段忽略
            }
        }
        return ids;
    }

    /** 配置更新载荷（apiKey 写入专用语义：null 不改、空串不改、__CLEAR__ 清除）。 */
    @Data
    public static class SkillEngineConfigUpdate {
        private String skillMode;
        private String skillModelSource;
        private String skillProtocol;
        private String skillEndpoint;
        private String apiKey;
        private String skillModel;
        private Double skillTemperature;
        private Integer skillMaxTokens;
        private String skillGrayProjectIdsCsv;
    }
}
