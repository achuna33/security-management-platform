package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.entity.SystemSetting;
import com.codeaudit.code_audit_backend.repository.SystemSettingRepository;
import com.codeaudit.common.error.AppException;
import com.codeaudit.common.error.ErrorCode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.util.unit.DataSize;

import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

/**
 * 代码包大小上限（平台上限，由平台设置「上传限制」页签维护）。
 *
 * <p>两层上限：硬上限 = {@code spring.servlet.multipart.max-file-size}（启动期固定，超限由
 * {@code GlobalExceptionHandler.handleMaxUploadSize} 兜底回 413）；平台上限 = system_settings 的
 * {@link #SETTING_KEY}，取值 1..硬上限 MB，缺省即硬上限。读取缓存 3 秒（同
 * {@code ContentBlobStoreFactory}）——设置页改完 ≤3s 生效，无需重启；每次上传都查库不划算。
 *
 * <p>读取侧宽容：缺失 / 停用 / 空白 / 非法一律回落硬上限（设置不可用不应拖垮上传）；
 * 写入侧严格：{@link #parseLimitMb} 是设置页保存与读取共用的唯一校验口径。
 *
 * <p>放在 scan-orch 模块：设置实体与仓库在此，入库服务（scan-orch）和预检过滤器（backend）都能直接注入。
 */
@Component
public class UploadLimitResolver {

    public static final String SETTING_KEY = "upload.max-size-mb";

    /** 设置生效延迟上限；同时避免每次上传都查库。 */
    static final long RESOLVE_TTL_MS = 3000;
    private static final long MB = 1024L * 1024L;
    private static final long DEFAULT_HARD_LIMIT_BYTES = 2048L * MB;

    private static final Logger log = LoggerFactory.getLogger(UploadLimitResolver.class);

    private final SystemSettingRepository systemSettingRepository;
    private final long hardLimitBytes;
    private final long resolveTtlMs;

    private volatile Integer cachedMaxMb;
    private volatile long cachedAt;

    // 有两个构造器时 Spring 不会自行挑选用哪个（会去找无参构造器），须显式标注注入用哪一个
    @Autowired
    public UploadLimitResolver(
            SystemSettingRepository systemSettingRepository,
            @Value("${spring.servlet.multipart.max-file-size:2048MB}") String multipartMaxFileSize) {
        this(systemSettingRepository, multipartMaxFileSize, RESOLVE_TTL_MS);
    }

    UploadLimitResolver(SystemSettingRepository systemSettingRepository, String multipartMaxFileSize,
                        long resolveTtlMs) {
        this.systemSettingRepository = systemSettingRepository;
        this.hardLimitBytes = toBytes(multipartMaxFileSize);
        this.resolveTtlMs = resolveTtlMs;
    }

    /** 当前生效的代码包大小上限（字节）。 */
    public long maxBytes() {
        return (long) resolve() * MB;
    }

    /** 当前生效的代码包大小上限（MB），整数值。 */
    public int maxSizeMb() {
        return resolve();
    }

    /** 硬上限（MB）：设置页可调范围的上界。 */
    public int hardLimitMb() {
        return (int) (hardLimitBytes / MB);
    }

    /**
     * 超限异常：413 / PAYLOAD_TOO_LARGE，文案带实际大小、生效上限与调整入口。
     * 预检过滤器、入库服务、URL 下载器共用，保证三处口径一致。
     *
     * <p>生效上限已是硬上限（默认值即如此）时不再指引去设置页——那里最多也只能调到这个值。
     */
    public AppException limitExceeded(long actualBytes) {
        int limitMb = resolve();
        Map<String, Object> details = new LinkedHashMap<String, Object>();
        details.put("limitMb", Integer.valueOf(limitMb));
        details.put("limitBytes", Long.valueOf((long) limitMb * MB));
        if (actualBytes >= 0) {
            details.put("actualBytes", Long.valueOf(actualBytes));
        }
        String hint = limitMb >= hardLimitMb()
                ? "（已是可设置的最大值）"
                : "（可在「平台设置 → 上传限制」调整）";
        String message = "代码包 " + toMegabytes(actualBytes) + " 超过平台上限 " + limitMb + "MB"
                + hint + "，请精简后重试";
        return new AppException(ErrorCode.PAYLOAD_TOO_LARGE, message, details);
    }

    /**
     * 设置值的唯一校验口径：1..hardLimitMb 的整数（MB）。
     *
     * @throws IllegalArgumentException 不合法时抛出，文案可直接回给设置页
     */
    public static int parseLimitMb(String raw, int hardLimitMb) {
        String text = raw == null ? "" : raw.trim();
        int value;
        try {
            value = Integer.parseInt(text);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("代码包大小上限须为整数（MB），当前值：" + (text.isEmpty() ? "空" : text));
        }
        if (value < 1 || value > hardLimitMb) {
            throw new IllegalArgumentException("代码包大小上限须在 1–" + hardLimitMb + " MB 之间，当前值：" + value);
        }
        return value;
    }

    private int resolve() {
        Integer cached = cachedMaxMb;
        if (cached != null && System.currentTimeMillis() - cachedAt < resolveTtlMs) {
            return cached;
        }
        synchronized (this) {
            cached = cachedMaxMb;
            if (cached != null && System.currentTimeMillis() - cachedAt < resolveTtlMs) {
                return cached;
            }
            int limitMb = readLimitMb();
            cachedMaxMb = limitMb;
            cachedAt = System.currentTimeMillis();
            return limitMb;
        }
    }

    /** system_setting(enabled) → 硬上限；查询异常按硬上限（设置不可用不应拖垮上传）。 */
    private int readLimitMb() {
        int hardLimitMb = hardLimitMb();
        if (systemSettingRepository == null) {
            return hardLimitMb;
        }
        try {
            SystemSetting setting = systemSettingRepository.findBySettingKey(SETTING_KEY).orElse(null);
            if (setting == null || !setting.isEnabled() || !StringUtils.hasText(setting.getSettingValue())) {
                return hardLimitMb;
            }
            return parseLimitMb(setting.getSettingValue(), hardLimitMb);
        } catch (Exception e) {
            log.debug("读取上传上限设置失败，按硬上限处理 key={} : {}", SETTING_KEY, e.getMessage());
            return hardLimitMb;
        }
    }

    private static long toBytes(String dataSize) {
        if (dataSize == null || dataSize.trim().isEmpty()) {
            return DEFAULT_HARD_LIMIT_BYTES;
        }
        try {
            long bytes = DataSize.parse(dataSize.trim()).toBytes();
            return bytes > 0 ? bytes : DEFAULT_HARD_LIMIT_BYTES;
        } catch (RuntimeException e) {
            log.warn("multipart 上限配置无法解析，硬上限按 2048MB 处理: {}", dataSize);
            return DEFAULT_HARD_LIMIT_BYTES;
        }
    }

    private static String toMegabytes(long bytes) {
        if (bytes < 0) {
            return "未知大小";
        }
        return String.format(Locale.ROOT, "%.1fMB", bytes / (double) MB);
    }
}
