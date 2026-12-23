package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.entity.SystemSetting;
import com.codeaudit.code_audit_backend.repository.SystemSettingRepository;
import com.codeaudit.code_audit_backend.service.UploadLimitResolver;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 代码包上传上限保存防呆：1..硬上限 的整数（MB）。越界值若落库，读取侧只会静默回落硬上限，
 * 设置页显示的数就对不上——所以在写入处拒掉（batch 该键 false 且不落库，create 抛 IllegalArgumentException）。
 */
class SystemSettingServiceImplUploadLimitGuardTest {

    private static final String KEY = UploadLimitResolver.SETTING_KEY;

    private SystemSettingRepository repository;
    private SystemSettingServiceImpl service;

    @BeforeEach
    void setUp() {
        repository = mock(SystemSettingRepository.class);
        service = new SystemSettingServiceImpl();
        ReflectionTestUtils.setField(service, "systemSettingRepository", repository);
        ReflectionTestUtils.setField(service, "uploadLimitResolver", new UploadLimitResolver(null, "2048MB"));
        when(repository.findBySettingKey(anyString()))
                .thenReturn(Optional.<SystemSetting>empty());
        when(repository.save(any(SystemSetting.class)))
                .thenAnswer(inv -> inv.getArgument(0));
    }

    @Test
    void batch保存越界或非整数值_该键失败且不落库() {
        Map<String, String> payload = new HashMap<>();
        payload.put(KEY, "0");
        assertFalse(service.batchUpdateSettings(payload).get(KEY));

        payload.put(KEY, "4096");
        assertFalse(service.batchUpdateSettings(payload).get(KEY));

        payload.put(KEY, "abc");
        assertFalse(service.batchUpdateSettings(payload).get(KEY));

        payload.put(KEY, "");
        assertFalse(service.batchUpdateSettings(payload).get(KEY));

        verify(repository, never()).save(any(SystemSetting.class));
    }

    @Test
    void batch保存合法值_落库() {
        Map<String, String> payload = new HashMap<>();
        payload.put(KEY, "500");

        assertTrue(service.batchUpdateSettings(payload).get(KEY));
        verify(repository, atLeastOnce()).save(argThat(setting ->
                KEY.equals(setting.getSettingKey()) && "500".equals(setting.getSettingValue())));
    }

    @Test
    void batch保存其它键_不经上传上限校验() {
        Map<String, String> payload = new HashMap<>();
        payload.put("ui.systemTitle", "not-a-number");

        assertTrue(service.batchUpdateSettings(payload).get("ui.systemTitle"));
        verify(repository, atLeastOnce()).save(any(SystemSetting.class));
    }

    @Test
    void createSetting带非法上限_抛IllegalArgumentException且文案含范围() {
        SystemSetting setting = new SystemSetting();
        setting.setSettingKey(KEY);
        setting.setSettingValue("5000");

        IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                () -> service.createSetting(setting));

        assertTrue(error.getMessage().contains("1–2048"), "unexpected: " + error.getMessage());
        verify(repository, never()).save(any(SystemSetting.class));
    }

    @Test
    void 部署硬上限较小时_可调范围随之收窄() {
        ReflectionTestUtils.setField(service, "uploadLimitResolver", new UploadLimitResolver(null, "1024MB"));
        Map<String, String> payload = new HashMap<>();

        payload.put(KEY, "2048");
        assertFalse(service.batchUpdateSettings(payload).get(KEY));

        payload.put(KEY, "1024");
        assertTrue(service.batchUpdateSettings(payload).get(KEY));
    }
}
