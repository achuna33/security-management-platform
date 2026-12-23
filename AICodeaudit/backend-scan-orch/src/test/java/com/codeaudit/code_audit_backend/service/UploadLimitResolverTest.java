package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.entity.SystemSetting;
import com.codeaudit.code_audit_backend.repository.SystemSettingRepository;
import com.codeaudit.common.error.AppException;
import com.codeaudit.common.error.ErrorCode;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.core.env.MapPropertySource;

import java.util.Collections;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 平台上传上限解析：读取侧宽容（缺失/停用/空白/非法/查库失败一律回落硬上限），
 * 写入侧严格（parseLimitMb 是设置页保存与读取共用的口径），读取带 TTL 缓存。
 */
class UploadLimitResolverTest {

    private static final long MB = 1024L * 1024L;
    private static final long NO_TTL = 0L;

    private SystemSettingRepository repository;

    @BeforeEach
    void setUp() {
        repository = mock(SystemSettingRepository.class);
        when(repository.findBySettingKey(anyString())).thenReturn(Optional.<SystemSetting>empty());
    }

    @Test
    void missingSettingFallsBackToHardLimit() {
        UploadLimitResolver resolver = new UploadLimitResolver(repository, "2048MB", NO_TTL);

        assertEquals(2048, resolver.maxSizeMb());
        assertEquals(2048L * MB, resolver.maxBytes());
        assertEquals(2048, resolver.hardLimitMb());
    }

    @Test
    void disabledOrBlankSettingFallsBackToHardLimit() {
        UploadLimitResolver resolver = new UploadLimitResolver(repository, "2048MB", NO_TTL);

        when(repository.findBySettingKey(UploadLimitResolver.SETTING_KEY))
                .thenReturn(Optional.of(setting("100", false)));
        assertEquals(2048, resolver.maxSizeMb());

        when(repository.findBySettingKey(UploadLimitResolver.SETTING_KEY))
                .thenReturn(Optional.of(setting("   ", true)));
        assertEquals(2048, resolver.maxSizeMb());
    }

    @Test
    void validSettingTakesEffect() {
        when(repository.findBySettingKey(UploadLimitResolver.SETTING_KEY))
                .thenReturn(Optional.of(setting(" 500 ", true)));
        UploadLimitResolver resolver = new UploadLimitResolver(repository, "2048MB", NO_TTL);

        assertEquals(500, resolver.maxSizeMb());
        assertEquals(500L * MB, resolver.maxBytes());
        assertEquals(2048, resolver.hardLimitMb());
    }

    @Test
    void outOfRangeOrGarbageFallsBackToHardLimit() {
        UploadLimitResolver resolver = new UploadLimitResolver(repository, "2048MB", NO_TTL);

        for (String bad : new String[]{"0", "-5", "4096", "abc", "1.5"}) {
            when(repository.findBySettingKey(UploadLimitResolver.SETTING_KEY))
                    .thenReturn(Optional.of(setting(bad, true)));
            assertEquals(2048, resolver.maxSizeMb(), "should fall back for value: " + bad);
        }
    }

    @Test
    void repositoryFailureFallsBackToHardLimit() {
        when(repository.findBySettingKey(UploadLimitResolver.SETTING_KEY))
                .thenThrow(new RuntimeException("db down"));
        UploadLimitResolver resolver = new UploadLimitResolver(repository, "2048MB", NO_TTL);

        assertEquals(2048, resolver.maxSizeMb());
    }

    @Test
    void hardLimitFollowsMultipartProperty() {
        // 部署把 multipart 上限调到 1024MB：硬上限随之变化，设置值 1024 生效
        when(repository.findBySettingKey(UploadLimitResolver.SETTING_KEY))
                .thenReturn(Optional.of(setting("1024", true)));
        UploadLimitResolver resolver = new UploadLimitResolver(repository, "1024MB", NO_TTL);
        assertEquals(1024, resolver.hardLimitMb());
        assertEquals(1024, resolver.maxSizeMb());

        // 设置值超过部署的硬上限：按硬上限夹住，而不是越过 multipart 上限
        when(repository.findBySettingKey(UploadLimitResolver.SETTING_KEY))
                .thenReturn(Optional.of(setting("2048", true)));
        assertEquals(1024, resolver.maxSizeMb());

        // multipart 配置无法解析：硬上限按 2048MB
        assertEquals(2048, new UploadLimitResolver(repository, "garbage", NO_TTL).hardLimitMb());
    }

    @Test
    void cachedWithinTtlAndRefreshedAfter() {
        when(repository.findBySettingKey(UploadLimitResolver.SETTING_KEY))
                .thenReturn(Optional.of(setting("100", true)));
        UploadLimitResolver cached = new UploadLimitResolver(repository, "2048MB", 60_000L);

        assertEquals(100, cached.maxSizeMb());
        when(repository.findBySettingKey(UploadLimitResolver.SETTING_KEY))
                .thenReturn(Optional.of(setting("200", true)));
        assertEquals(100, cached.maxSizeMb());
        verify(repository, times(1)).findBySettingKey(UploadLimitResolver.SETTING_KEY);

        // TTL 过期后（这里用 0 模拟）重新读库：设置页改完即生效
        UploadLimitResolver uncached = new UploadLimitResolver(repository, "2048MB", NO_TTL);
        assertEquals(200, uncached.maxSizeMb());
    }

    @Test
    void parseLimitMbEnforcesIntegerRange() {
        assertEquals(1, UploadLimitResolver.parseLimitMb("1", 2048));
        assertEquals(2048, UploadLimitResolver.parseLimitMb(" 2048 ", 2048));

        for (String bad : new String[]{"0", "2049", "abc", "1.5", "", null}) {
            assertThrows(IllegalArgumentException.class, () -> UploadLimitResolver.parseLimitMb(bad, 2048),
                    "should reject: " + bad);
        }
        IllegalArgumentException outOfRange = assertThrows(IllegalArgumentException.class,
                () -> UploadLimitResolver.parseLimitMb("5000", 2048));
        assertTrue(outOfRange.getMessage().contains("1–2048"));
    }

    @Test
    void limitExceededCarries413AndDetails() {
        when(repository.findBySettingKey(UploadLimitResolver.SETTING_KEY))
                .thenReturn(Optional.of(setting("500", true)));
        UploadLimitResolver resolver = new UploadLimitResolver(repository, "2048MB", NO_TTL);

        AppException ex = resolver.limitExceeded(1029142956L);

        assertEquals(ErrorCode.PAYLOAD_TOO_LARGE, ex.getErrorCode());
        assertEquals(413, ex.getHttpStatus());
        assertTrue(ex.getMessage().contains("981.5MB"));
        assertTrue(ex.getMessage().contains("500MB"));
        assertTrue(ex.getMessage().contains("平台设置"));
        assertEquals(500, detailsOf(ex).get("limitMb"));
        assertEquals(500L * MB, detailsOf(ex).get("limitBytes"));
        assertEquals(1029142956L, detailsOf(ex).get("actualBytes"));
    }

    @Test
    void limitExceededAtHardLimitDoesNotSendUserToSettings() {
        // 默认配置（上限 = 硬上限 2048）：设置页最多也只能调到这个值，不该再指引「可调整」
        UploadLimitResolver resolver = new UploadLimitResolver(repository, "2048MB", NO_TTL);

        AppException ex = resolver.limitExceeded(3L * 1024 * MB);

        assertTrue(ex.getMessage().contains("超过平台上限 2048MB"), "unexpected: " + ex.getMessage());
        assertTrue(ex.getMessage().contains("已是可设置的最大值"), "unexpected: " + ex.getMessage());
        assertFalse(ex.getMessage().contains("调整"), "unexpected: " + ex.getMessage());
    }

    /**
     * 回归：本类有两个构造器（生产用 + 测试用的包内构造器）。Spring 遇到多构造器且没有 @Autowired 时会去找
     * 无参构造器，容器启动直接失败（NoSuchMethodException: &lt;init&gt;）。单测都是直接 new，只有让容器真正装配一次才测得出。
     */
    @Test
    void springContainerCanInstantiateBeanWithTwoConstructors() {
        try (AnnotationConfigApplicationContext context = new AnnotationConfigApplicationContext()) {
            context.getEnvironment().getPropertySources().addFirst(new MapPropertySource("test",
                    Collections.<String, Object>singletonMap("spring.servlet.multipart.max-file-size", "512MB")));
            context.registerBean(SystemSettingRepository.class, () -> repository);
            context.register(UploadLimitResolver.class);
            context.refresh();

            UploadLimitResolver resolver = context.getBean(UploadLimitResolver.class);
            assertEquals(512, resolver.hardLimitMb());
            assertEquals(512, resolver.maxSizeMb());
        }
    }

    @SuppressWarnings("unchecked")
    private static java.util.Map<String, Object> detailsOf(AppException ex) {
        return (java.util.Map<String, Object>) ex.getDetails();
    }

    private static SystemSetting setting(String value, boolean enabled) {
        SystemSetting setting = new SystemSetting();
        setting.setSettingKey(UploadLimitResolver.SETTING_KEY);
        setting.setSettingValue(value);
        setting.setEnabled(enabled);
        return setting;
    }
}
