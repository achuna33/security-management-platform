package com.codeaudit.code_audit_backend.audit.ai.codestore;

import com.codeaudit.code_audit_backend.entity.SystemSetting;
import com.codeaudit.code_audit_backend.repository.SystemSettingRepository;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 正文层后端选择器(运行时可切,系统设置驱动)。
 *
 * <p>解析链(每项):system_setting(setting_key,enabled=true,设置页开关)→
 * application.properties(@Value 默认)。结果缓存 3 秒——设置页改完 ≤3s 生效,无需重启;
 * blob 操作高频,不能每次落库。object 实例按生效配置缓存,配置变更自动重建。
 *
 * <p>设置页目录键(docs §17):ai.audit.code-store-blob-{backend,endpoint,bucket,
 * access-key,secret-key}(type=codestore)。
 */
@Slf4j
@Component
public class ContentBlobStoreFactory {

    /** 设置生效延迟上限;同时避免每次 blob 操作查库。 */
    static final long RESOLVE_TTL_MS = 3000;

    public static final String KEY_BACKEND = "ai.audit.code-store-blob-backend";
    public static final String KEY_ENDPOINT = "ai.audit.code-store-blob-endpoint";
    public static final String KEY_BUCKET = "ai.audit.code-store-blob-bucket";
    public static final String KEY_ACCESS_KEY = "ai.audit.code-store-blob-access-key";
    public static final String KEY_SECRET_KEY = "ai.audit.code-store-blob-secret-key";

    private final FileBlobStore fileBlobStore;
    private final SystemSettingRepository systemSettingRepository;

    @Value("${ai.audit.code-store-blob-backend:file}")
    private String defaultBackend;

    @Value("${ai.audit.code-store-blob-endpoint:http://localhost:9000}")
    private String defaultEndpoint;

    @Value("${ai.audit.code-store-blob-bucket:aicodeaudit-derived}")
    private String defaultBucket;

    @Value("${ai.audit.code-store-blob-access-key:}")
    private String defaultAccessKey;

    @Value("${ai.audit.code-store-blob-secret-key:}")
    private String defaultSecretKey;

    private volatile ResolvedConfig cached;
    private volatile long cachedAt;

    private volatile String cachedObjectInstanceKey;
    private volatile HttpObjectBlobStore cachedObjectInstance;

    public ContentBlobStoreFactory(FileBlobStore fileBlobStore,
                                   SystemSettingRepository systemSettingRepository) {
        this.fileBlobStore = fileBlobStore;
        this.systemSettingRepository = systemSettingRepository;
    }

    /** 当前生效后端(file/object);object 按生效配置复用实例。 */
    public ContentBlobStore active() {
        ResolvedConfig config = resolve();
        if (!"object".equalsIgnoreCase(config.backend)) {
            return fileBlobStore;
        }
        String instanceKey = config.instanceKey();
        HttpObjectBlobStore instance = cachedObjectInstance;
        if (instance == null || !instanceKey.equals(cachedObjectInstanceKey)) {
            synchronized (this) {
                instance = cachedObjectInstance;
                if (instance == null || !instanceKey.equals(cachedObjectInstanceKey)) {
                    instance = new HttpObjectBlobStore(
                            config.endpoint, config.bucket, config.accessKey, config.secretKey);
                    cachedObjectInstance = instance;
                    cachedObjectInstanceKey = instanceKey;
                }
            }
        }
        return instance;
    }

    /** status API 展示:当前后端 + 生效配置(密钥打码) + 实时连通性(TODO-128 L1)。 */
    public Map<String, Object> describe() {
        ResolvedConfig config = resolve();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("backend", config.backend);
        out.put("endpoint", config.endpoint);
        out.put("bucket", config.bucket);
        out.put("accessKey", mask(config.accessKey));
        out.put("secretKey", mask(config.secretKey));
        if ("object".equalsIgnoreCase(config.backend)) {
            HttpObjectBlobStore.ProbeResult probe =
                    HttpObjectBlobStore.probe(config.endpoint);
            Map<String, Object> probeMap = new LinkedHashMap<>();
            probeMap.put("reachable", probe.reachable);
            probeMap.put("httpStatus", probe.httpStatus);
            probeMap.put("error", probe.error);
            probeMap.put("latencyMs", probe.latencyMs);
            out.put("probe", probeMap);
        }
        return out;
    }

    private ResolvedConfig resolve() {
        long now = System.currentTimeMillis();
        ResolvedConfig config = cached;
        if (config != null && now - cachedAt < RESOLVE_TTL_MS) {
            return config;
        }
        synchronized (this) {
            config = cached;
            if (config != null && System.currentTimeMillis() - cachedAt < RESOLVE_TTL_MS) {
                return config;
            }
            config = new ResolvedConfig(
                    settingOrDefault(KEY_BACKEND, defaultBackend),
                    settingOrDefault(KEY_ENDPOINT, defaultEndpoint),
                    settingOrDefault(KEY_BUCKET, defaultBucket),
                    settingOrDefault(KEY_ACCESS_KEY, defaultAccessKey),
                    settingOrDefault(KEY_SECRET_KEY, defaultSecretKey));
            cached = config;
            cachedAt = System.currentTimeMillis();
            return config;
        }
    }

    /** system_setting(enabled)→属性默认;查询异常按属性默认(设置不可用不应拖垮取码)。 */
    private String settingOrDefault(String key, String propertyDefault) {
        String fallback = propertyDefault == null ? "" : propertyDefault.trim();
        if (systemSettingRepository == null) {
            return fallback;
        }
        try {
            SystemSetting setting = systemSettingRepository.findBySettingKey(key).orElse(null);
            if (setting != null && setting.isEnabled()
                    && setting.getSettingValue() != null && !setting.getSettingValue().trim().isEmpty()) {
                return setting.getSettingValue().trim();
            }
        } catch (Exception e) {
            log.debug("读取 system_setting 失败 key={}: {}", key, e.getMessage());
        }
        return fallback;
    }

    private static String mask(String secret) {
        if (secret == null || secret.isEmpty()) {
            return "";
        }
        if (secret.length() <= 4) {
            return "****";
        }
        return secret.substring(0, 2) + "****" + secret.substring(secret.length() - 2);
    }

    static final class ResolvedConfig {
        final String backend;
        final String endpoint;
        final String bucket;
        final String accessKey;
        final String secretKey;

        ResolvedConfig(String backend, String endpoint, String bucket,
                       String accessKey, String secretKey) {
            this.backend = backend;
            this.endpoint = endpoint;
            this.bucket = bucket;
            this.accessKey = accessKey;
            this.secretKey = secretKey;
        }

        String instanceKey() {
            return backend + "|" + endpoint + "|" + bucket + "|" + accessKey + "|" + secretKey;
        }
    }
}
