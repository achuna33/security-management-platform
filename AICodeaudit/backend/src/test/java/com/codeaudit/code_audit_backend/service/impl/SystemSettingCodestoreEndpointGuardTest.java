package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.entity.SystemSetting;
import com.codeaudit.code_audit_backend.repository.SystemSettingRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * TODO-128 L1：codestore 对象存储地址保存防呆——
 * 非空值必须探测可达（事故形态：http://localhost:9000 固化进 DB 后容器内 Connection refused
 * 潜伏一个月）；空值放行（回落部署环境配置）；非 endpoint 键不受影响。
 * 不可达地址用 127.0.0.1:1（端口 1 无监听，快速 Connection refused，测试稳定）。
 */
class SystemSettingCodestoreEndpointGuardTest {

    private static final String KEY_ENDPOINT = "ai.audit.code-store-blob-endpoint";
    private static final String KEY_BUCKET = "ai.audit.code-store-blob-bucket";

    private SystemSettingRepository repository;
    private SystemSettingServiceImpl service;

    @BeforeEach
    void setUp() {
        repository = mock(SystemSettingRepository.class);
        service = new SystemSettingServiceImpl();
        ReflectionTestUtils.setField(service, "systemSettingRepository", repository);
        when(repository.findBySettingKey(anyString()))
                .thenReturn(Optional.<SystemSetting>empty());
        when(repository.save(any(SystemSetting.class)))
                .thenAnswer(inv -> inv.getArgument(0));
    }

    @Test
    void batch保存不可达地址_该键失败且不落库() {
        Map<String, String> payload = new HashMap<>();
        payload.put(KEY_ENDPOINT, "http://127.0.0.1:1");

        Map<String, Boolean> result = service.batchUpdateSettings(payload);

        assertFalse(result.get(KEY_ENDPOINT));
        verify(repository, never()).save(any(SystemSetting.class));
    }

    @Test
    void batch保存空值_放行() {
        Map<String, String> payload = new HashMap<>();
        payload.put(KEY_ENDPOINT, "");

        Map<String, Boolean> result = service.batchUpdateSettings(payload);

        assertTrue(result.get(KEY_ENDPOINT));
        verify(repository, atLeastOnce()).save(any(SystemSetting.class));
    }

    @Test
    void batch保存非endpoint键_不做探测() {
        Map<String, String> payload = new HashMap<>();
        payload.put(KEY_BUCKET, "aicodeaudit-derived");

        Map<String, Boolean> result = service.batchUpdateSettings(payload);

        assertTrue(result.get(KEY_BUCKET));
        verify(repository, atLeastOnce()).save(any(SystemSetting.class));
    }

    @Test
    void createSetting带不可达地址_抛IllegalArgumentException() {
        SystemSetting setting = new SystemSetting();
        setting.setSettingKey(KEY_ENDPOINT);
        setting.setSettingValue("http://127.0.0.1:1");

        try {
            service.createSetting(setting);
            org.junit.jupiter.api.Assertions.fail("应拒绝保存不可达地址");
        } catch (IllegalArgumentException expected) {
            assertTrue(expected.getMessage().contains("不可达"));
        }
    }
}
