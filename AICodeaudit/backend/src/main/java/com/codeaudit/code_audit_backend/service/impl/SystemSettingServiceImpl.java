package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.entity.SystemSetting;
import com.codeaudit.code_audit_backend.repository.SystemSettingRepository;
import com.codeaudit.code_audit_backend.service.SystemSettingService;
import com.codeaudit.code_audit_backend.service.UploadLimitResolver;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.util.*;

@Service
public class SystemSettingServiceImpl implements SystemSettingService {

    @Autowired
    private SystemSettingRepository systemSettingRepository;

    /** 仅用于上传上限保存时给出硬上限（可调范围上界）；读取侧不经过本类。 */
    @Autowired
    private UploadLimitResolver uploadLimitResolver;

    // 默认系统设置值
    private static final Map<String, Map<String, Object>> DEFAULT_SETTINGS = new HashMap<>();

    static {
        // 代码包上传大小上限（平台设置「上传限制」；读取与生效见 UploadLimitResolver，缺省即硬上限）
        DEFAULT_SETTINGS.put(UploadLimitResolver.SETTING_KEY,
                createDefaultConfig("2048", "代码包上传大小上限(MB)", "upload"));

        // 审计配置
        DEFAULT_SETTINGS.put("audit.maxFileSize", createDefaultConfig("50", "最大文件大小(MB)", "audit"));
        DEFAULT_SETTINGS.put("audit.maxClassCount", createDefaultConfig("1000", "最大类数量", "audit"));
        DEFAULT_SETTINGS.put("audit.timeoutMinutes", createDefaultConfig("30", "审计超时时间(分钟)", "audit"));
        DEFAULT_SETTINGS.put("audit.threadPoolSize", createDefaultConfig("4", "审计线程池大小", "audit"));

        // 存储配置
        DEFAULT_SETTINGS.put("storage.uploadDir", createDefaultConfig("/uploads", "文件上传目录", "storage"));
        DEFAULT_SETTINGS.put("storage.maxTotalSize", createDefaultConfig("5000", "最大存储容量(MB)", "storage"));
        DEFAULT_SETTINGS.put("storage.retentionDays", createDefaultConfig("30", "文件保留天数", "storage"));

        // 通知配置
        DEFAULT_SETTINGS.put("notification.enabled", createDefaultConfig("true", "启用通知", "notification"));
        DEFAULT_SETTINGS.put("notification.emailServer", createDefaultConfig("smtp.example.com", "邮件服务器", "notification"));
        DEFAULT_SETTINGS.put("notification.emailPort", createDefaultConfig("587", "邮件服务器端口", "notification"));
        DEFAULT_SETTINGS.put("notification.emailUsername", createDefaultConfig("", "邮件用户名", "notification"));
        DEFAULT_SETTINGS.put("notification.emailPassword", createDefaultConfig("", "邮件密码", "notification"));

        // 系统配置
        DEFAULT_SETTINGS.put("system.maxProjects", createDefaultConfig("100", "最大项目数量", "system"));
        DEFAULT_SETTINGS.put("system.maxUsers", createDefaultConfig("50", "最大用户数量", "system"));
        DEFAULT_SETTINGS.put("system.sessionTimeout", createDefaultConfig("30", "会话超时时间(分钟)", "system"));
        DEFAULT_SETTINGS.put("system.logLevel", createDefaultConfig("INFO", "系统日志级别", "system"));
        DEFAULT_SETTINGS.put("ui.defaultSkin", createDefaultConfig("default-light", "系统默认界面皮肤", "ui"));
        DEFAULT_SETTINGS.put("ui.systemTitle", createDefaultConfig("随影·代码审计系统", "系统标题", "ui"));
        DEFAULT_SETTINGS.put("ui.systemIcon", createDefaultConfig("/system-icon.png", "系统图标 URL", "ui"));

        // 安全配置
        DEFAULT_SETTINGS.put("security.passwordExpiryDays", createDefaultConfig("90", "密码过期天数", "security"));
        DEFAULT_SETTINGS.put("security.maxLoginAttempts", createDefaultConfig("5", "最大登录尝试次数", "security"));
        DEFAULT_SETTINGS.put("security.lockoutDurationMinutes", createDefaultConfig("30", "账户锁定时间(分钟)", "security"));
        DEFAULT_SETTINGS.put("security.allowedOrigins", createDefaultConfig("*", "允许的跨域来源", "security"));

        // 补码内容库正文层(docs/supplement-code-store-design.md §17;系统设置运行时切换,免重启)
        DEFAULT_SETTINGS.put("ai.audit.code-store-blob-backend",
                createDefaultConfig("file", "补码内容库正文后端:file(本地文件)/object(对象存储)", "codestore"));
        // TODO-128：默认留空——空值在解析链中回落 application.properties(容器=minio:9000/本机=localhost:9000)，
        // 避免跨环境固化（2026-09-10 种子把 localhost:9000 固化进 DB 导致容器内导入 Connection refused 一个月）
        DEFAULT_SETTINGS.put("ai.audit.code-store-blob-endpoint",
                createDefaultConfig("", "对象存储地址(path-style);留空=跟随部署环境配置", "codestore"));
        DEFAULT_SETTINGS.put("ai.audit.code-store-blob-bucket",
                createDefaultConfig("aicodeaudit-derived", "对象存储桶名", "codestore"));
        DEFAULT_SETTINGS.put("ai.audit.code-store-blob-access-key",
                createDefaultConfig("", "对象存储 AccessKey(私有桶 SigV4 签名用)", "codestore"));
        DEFAULT_SETTINGS.put("ai.audit.code-store-blob-secret-key",
                createDefaultConfig("", "对象存储 SecretKey(私有桶 SigV4 签名用)", "codestore"));
    }

    // 创建默认配置映射
    private static Map<String, Object> createDefaultConfig(String value, String description, String type) {
        Map<String, Object> config = new HashMap<>();
        config.put("value", value);
        config.put("description", description);
        config.put("type", type);
        return config;
    }

    @Override
    public List<SystemSetting> getAllSettings() {
        return systemSettingRepository.findAll();
    }

    @Override
    public SystemSetting getSettingById(Long id) {
        return systemSettingRepository.findById(id).orElse(null);
    }

    @Override
    public SystemSetting getSettingByKey(String settingKey) {
        return systemSettingRepository.findBySettingKey(settingKey).orElseGet(() -> createDefaultSetting(settingKey));
    }

    @Override
    public List<SystemSetting> getSettingsByType(String settingType) {
        return systemSettingRepository.findBySettingType(settingType);
    }

    @Override
    public SystemSetting createSetting(SystemSetting setting) {
        // 检查键名是否已存在
        if (systemSettingRepository.findBySettingKey(setting.getSettingKey()).isPresent()) {
            throw new IllegalArgumentException("Setting key already exists: " + setting.getSettingKey());
        }
        validateCodestoreBlobEndpoint(setting.getSettingKey(), setting.getSettingValue());
        validateUploadLimit(setting.getSettingKey(), setting.getSettingValue());
        return systemSettingRepository.save(setting);
    }

    @Override
    public SystemSetting updateSetting(Long id, SystemSetting setting) {
        SystemSetting existingSetting = systemSettingRepository.findById(id).orElse(null);
        if (existingSetting != null) {
            existingSetting.setSettingKey(setting.getSettingKey());
            existingSetting.setSettingValue(setting.getSettingValue());
            existingSetting.setDescription(setting.getDescription());
            existingSetting.setSettingType(setting.getSettingType());
            existingSetting.setEnabled(setting.isEnabled());
            validateCodestoreBlobEndpoint(existingSetting.getSettingKey(), existingSetting.getSettingValue());
            validateUploadLimit(existingSetting.getSettingKey(), existingSetting.getSettingValue());
            return systemSettingRepository.save(existingSetting);
        }
        return null;
    }

    @Override
    public void deleteSetting(Long id) {
        systemSettingRepository.deleteById(id);
    }

    @Override
    public Map<String, Boolean> batchUpdateSettings(Map<String, String> settingsMap) {
        Map<String, Boolean> resultMap = new HashMap<>();
        for (Map.Entry<String, String> entry : settingsMap.entrySet()) {
            String key = entry.getKey();
            String value = entry.getValue();
            try {
                validateCodestoreBlobEndpoint(key, value);
                validateUploadLimit(key, value);
                SystemSetting setting = systemSettingRepository.findBySettingKey(key).orElseGet(() -> createDefaultSetting(key));
                setting.setSettingValue(value);
                systemSettingRepository.save(setting);
                resultMap.put(key, true);
            } catch (Exception e) {
                resultMap.put(key, false);
            }
        }
        return resultMap;
    }

    /**
     * TODO-128 L1：codestore 对象存储地址保存防呆——非空值必须探测可达
     * （GET {endpoint}/minio/health/live），杜绝把「本机直跑语义的 localhost」固化进
     * 跨环境部署（2026-09-10 种子固化导致容器内导入 Connection refused 潜伏一个月）。
     * 空值放行：解析链回落 application.properties（容器 minio:9000 / 本机 localhost:9000）。
     */
    private void validateCodestoreBlobEndpoint(String key, String value) {
        if (!"ai.audit.code-store-blob-endpoint".equals(key) || value == null) {
            return;
        }
        String candidate = value.trim();
        if (candidate.isEmpty()) {
            return;
        }
        com.codeaudit.code_audit_backend.audit.ai.codestore.HttpObjectBlobStore.ProbeResult probe =
                com.codeaudit.code_audit_backend.audit.ai.codestore.HttpObjectBlobStore.probe(candidate);
        if (!probe.reachable) {
            throw new IllegalArgumentException("对象存储地址不可达(" + probe.error + ", "
                    + probe.latencyMs + "ms): " + candidate
                    + "；请确认 MinIO/S3 已启动且地址在当前部署环境内可解析，或留空以跟随部署环境配置");
        }
    }

    /**
     * 代码包上传上限保存防呆：必须是 1..硬上限 的整数（MB），与读取侧
     * {@link UploadLimitResolver#parseLimitMb} 同一口径——越界值落库后读取侧只会静默回落硬上限，
     * 设置页显示的数就对不上了，所以在写入处直接拒。
     */
    private void validateUploadLimit(String key, String value) {
        if (!UploadLimitResolver.SETTING_KEY.equals(key) || value == null) {
            return;
        }
        int hardLimitMb = uploadLimitResolver != null ? uploadLimitResolver.hardLimitMb() : 2048;
        UploadLimitResolver.parseLimitMb(value, hardLimitMb);
    }

    @Override
    public boolean resetSettingsToDefault(String settingType) {
        try {
            if (settingType != null) {
                // 重置指定类型的设置
                for (Map.Entry<String, Map<String, Object>> entry : DEFAULT_SETTINGS.entrySet()) {
                    if (entry.getValue().get("type").equals(settingType)) {
                        resetSettingToDefault(entry.getKey());
                    }
                }
            } else {
                // 重置所有设置
                for (String key : DEFAULT_SETTINGS.keySet()) {
                    resetSettingToDefault(key);
                }
            }
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    @Override
    public String getDefaultSettingValue(String settingKey) {
        Map<String, Object> defaultConfig = DEFAULT_SETTINGS.get(settingKey);
        return defaultConfig != null ? (String) defaultConfig.get("value") : null;
    }

    // 创建默认设置
    private SystemSetting createDefaultSetting(String settingKey) {
        Map<String, Object> defaultConfig = DEFAULT_SETTINGS.get(settingKey);
        if (defaultConfig != null) {
            SystemSetting setting = new SystemSetting();
            setting.setSettingKey(settingKey);
            setting.setSettingValue((String) defaultConfig.get("value"));
            setting.setDescription((String) defaultConfig.get("description"));
            setting.setSettingType((String) defaultConfig.get("type"));
            setting.setEnabled(true);
            return systemSettingRepository.save(setting);
        }
        return null;
    }

    // 重置设置到默认值
    private void resetSettingToDefault(String settingKey) {
        Map<String, Object> defaultConfig = DEFAULT_SETTINGS.get(settingKey);
        if (defaultConfig != null) {
            SystemSetting setting = systemSettingRepository.findBySettingKey(settingKey).orElseGet(() -> new SystemSetting());
            setting.setSettingKey(settingKey);
            setting.setSettingValue((String) defaultConfig.get("value"));
            setting.setDescription((String) defaultConfig.get("description"));
            setting.setSettingType((String) defaultConfig.get("type"));
            setting.setEnabled(true);
            systemSettingRepository.save(setting);
        }
    }
}