package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.entity.SystemSetting;
import com.codeaudit.code_audit_backend.exception.GlobalExceptionHandler;
import com.codeaudit.code_audit_backend.service.SystemSettingService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.AuthenticationCredentialsNotFoundException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.config.annotation.method.configuration.EnableGlobalMethodSecurity;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.junit.jupiter.SpringExtension;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.Collections;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * TODO-241（运维验收 OPS-01 / OPS-28）：通用系统设置接口的授权与脱敏。
 * 普通用户不可读写；管理员可读、可批量保存；密钥类设置值不回显，留空 / 占位符 = 保持原值。
 */
@ExtendWith(SpringExtension.class)
@ContextConfiguration(classes = SystemSettingControllerAuthorizationTest.SecurityTestConfig.class)
class SystemSettingControllerAuthorizationTest {
    private static final String SECRET_KEY = "ai.audit.code-store-blob-secret-key";
    private static final String ACCESS_KEY = "ai.audit.code-store-blob-access-key";
    private static final String BUCKET_KEY = "ai.audit.code-store-blob-bucket";

    @Configuration
    @EnableGlobalMethodSecurity(prePostEnabled = true)
    static class SecurityTestConfig {
        @Bean SystemSettingService settingService() { return mock(SystemSettingService.class); }
        @Bean com.codeaudit.code_audit_backend.scan.ProjectGraphMutationGuard graphMutationGuard() {
            return mock(com.codeaudit.code_audit_backend.scan.ProjectGraphMutationGuard.class);
        }
        @Bean com.codeaudit.code_audit_backend.scan.hygiene.Neo4jGraphHygieneService graphHygieneService() {
            return mock(com.codeaudit.code_audit_backend.scan.hygiene.Neo4jGraphHygieneService.class);
        }
        @Bean SystemSettingController controller(SystemSettingService service) {
            SystemSettingController controller = new SystemSettingController();
            ReflectionTestUtils.setField(controller, "systemSettingService", service);
            return controller;
        }
    }

    @Autowired private SystemSettingController controller;
    @Autowired private SystemSettingService service;
    private MockMvc mvc;

    @BeforeEach
    void setUp() {
        reset(service);
        SecurityContextHolder.clearContext();
        mvc = MockMvcBuilders.standaloneSetup(controller).setControllerAdvice(new GlobalExceptionHandler()).build();
    }

    @AfterEach
    void clearContext() { SecurityContextHolder.clearContext(); }

    @Test
    void anonymousIsRejectedBeforeTouchingTheService() {
        assertThrows(AuthenticationCredentialsNotFoundException.class, () -> controller.getAllSettings());
        assertThrows(AuthenticationCredentialsNotFoundException.class, () -> controller.getSettingByKey(SECRET_KEY));
        verifyNoInteractions(service);
    }

    @Test
    void ordinaryUserCanNeitherReadNorWriteSettings() throws Exception {
        authenticate("ROLE_USER", "perm:project:update");

        mvc.perform(get("/api/system-settings")).andExpect(status().isForbidden());
        mvc.perform(get("/api/system-settings/key/" + SECRET_KEY)).andExpect(status().isForbidden());
        mvc.perform(get("/api/system-settings/type/codestore")).andExpect(status().isForbidden());
        mvc.perform(put("/api/system-settings/batch").contentType(MediaType.APPLICATION_JSON)
                .content("{\"" + SECRET_KEY + "\":\"leaked\"}")).andExpect(status().isForbidden());

        verifyNoInteractions(service);
    }

    @Test
    void adminCanReadSettingsButSecretValuesAreMasked() throws Exception {
        authenticate("ROLE_ADMIN", "perm:system:logs:view");
        when(service.getSettingByKey(SECRET_KEY)).thenReturn(setting(SECRET_KEY, "s3cr3t-value", "codestore"));
        when(service.getSettingByKey(ACCESS_KEY)).thenReturn(setting(ACCESS_KEY, "AKIA-example", "codestore"));
        when(service.getAllSettings()).thenReturn(Collections.singletonList(
                setting("notification.emailPassword", "mail-pass", "notification")));

        mvc.perform(get("/api/system-settings/key/" + SECRET_KEY))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.settingValue").value(SystemSettingController.MASKED_VALUE));
        mvc.perform(get("/api/system-settings/key/" + ACCESS_KEY))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.settingValue").value("AKIA-example"));
        mvc.perform(get("/api/system-settings"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].settingValue").value(SystemSettingController.MASKED_VALUE));
    }

    @Test
    void adminBatchSaveKeepsExistingSecretWhenPlaceholderOrBlankIsSentBack() throws Exception {
        authenticate("ROLE_ADMIN");
        when(service.batchUpdateSettings(anyMap())).thenReturn(Collections.singletonMap(BUCKET_KEY, true));

        // 占位符原样回传：不应被当成新值写库
        mvc.perform(put("/api/system-settings/batch").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"" + SECRET_KEY + "\":\"" + SystemSettingController.MASKED_VALUE
                                + "\",\"" + BUCKET_KEY + "\":\"b2\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("['" + SECRET_KEY + "']").value(true))
                .andExpect(jsonPath("['" + BUCKET_KEY + "']").value(true));

        @SuppressWarnings("unchecked")
        ArgumentCaptor<Map<String, String>> written = ArgumentCaptor.forClass(Map.class);
        verify(service).batchUpdateSettings(written.capture());
        assertEquals(1, written.getValue().size(), "密钥键不应进入写库入参");
        assertEquals("b2", written.getValue().get(BUCKET_KEY));
        assertFalse(written.getValue().containsKey(SECRET_KEY));
    }

    @Test
    void adminBatchSaveStillWritesANewSecretWhenOneIsProvided() throws Exception {
        authenticate("ROLE_ADMIN");
        when(service.batchUpdateSettings(anyMap())).thenReturn(Collections.singletonMap(SECRET_KEY, true));

        mvc.perform(put("/api/system-settings/batch").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"" + SECRET_KEY + "\":\"rotated-secret\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("['" + SECRET_KEY + "']").value(true));

        verify(service).batchUpdateSettings(eq(Collections.singletonMap(SECRET_KEY, "rotated-secret")));
    }

    @Test
    void adminCannotUseWriteEndpointsThatHaveNoPageEntryPoint() throws Exception {
        authenticate("ROLE_ADMIN");

        mvc.perform(post("/api/system-settings").contentType(MediaType.APPLICATION_JSON)
                .content("{\"settingKey\":\"x.y\",\"settingValue\":\"1\"}")).andExpect(status().isForbidden());
        mvc.perform(put("/api/system-settings/7").contentType(MediaType.APPLICATION_JSON)
                .content("{\"settingValue\":\"1\"}")).andExpect(status().isForbidden());
        mvc.perform(delete("/api/system-settings/7")).andExpect(status().isForbidden());
        mvc.perform(put("/api/system-settings/reset")).andExpect(status().isForbidden());
        mvc.perform(post("/api/system-settings/initialize")).andExpect(status().isForbidden());

        verifyNoInteractions(service);
    }

    @Test
    void superAdminCanUseLegacyWriteEndpointsAndResponsesStayMasked() throws Exception {
        authenticate("ROLE_SUPER_ADMIN");
        SystemSetting created = setting(SECRET_KEY, "fresh-secret", "codestore");
        when(service.createSetting(any(SystemSetting.class))).thenReturn(created);
        SystemSetting existing = setting(SECRET_KEY, "stored-secret", "codestore");
        when(service.getSettingById(9L)).thenReturn(existing);
        when(service.updateSetting(eq(9L), any(SystemSetting.class))).thenReturn(existing);

        mvc.perform(post("/api/system-settings").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"settingKey\":\"" + SECRET_KEY + "\",\"settingValue\":\"fresh-secret\"}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.settingValue").value(SystemSettingController.MASKED_VALUE));

        // 按 ID 更新时只改描述、值留空：密钥保持原值
        mvc.perform(put("/api/system-settings/9").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"settingValue\":\"\",\"description\":\"renamed\"}"))
                .andExpect(status().isOk());

        ArgumentCaptor<SystemSetting> updated = ArgumentCaptor.forClass(SystemSetting.class);
        verify(service).updateSetting(eq(9L), updated.capture());
        assertEquals("stored-secret", updated.getValue().getSettingValue(), "留空不应清掉已存密钥");
        assertEquals("renamed", updated.getValue().getDescription());
    }

    @Test
    void maskingHelpersFollowTheEnvironmentVariableConvention() {
        assertTrue(SystemSettingController.isSensitiveKey("ai.audit.code-store-blob-secret-key"));
        assertTrue(SystemSettingController.isSensitiveKey("notification.emailPassword"));
        assertTrue(SystemSettingController.isSensitiveKey("x.api_token"));
        assertTrue(SystemSettingController.isSensitiveKey("x.API_KEY"));
        assertFalse(SystemSettingController.isSensitiveKey("ai.audit.code-store-blob-access-key"));
        assertFalse(SystemSettingController.isSensitiveKey("ui.systemTitle"));
        assertFalse(SystemSettingController.isSensitiveKey(null));

        assertTrue(SystemSettingController.keepsExistingValue(null));
        assertTrue(SystemSettingController.keepsExistingValue("  "));
        assertTrue(SystemSettingController.keepsExistingValue(SystemSettingController.MASKED_VALUE));
        assertFalse(SystemSettingController.keepsExistingValue("new-value"));

        SystemSetting source = setting(SECRET_KEY, "plain", "codestore");
        SystemSetting copy = SystemSettingController.masked(source);
        assertEquals(SystemSettingController.MASKED_VALUE, copy.getSettingValue());
        assertEquals("plain", source.getSettingValue(), "脱敏必须返回副本，不得改写原实体");
        assertEquals("codestore", copy.getSettingType());
    }

    @Test
    void numericSettingsWhoseNamesContainSensitiveWordsStayReadable() {
        // 键名带 PASSWORD / TOKEN、但只是数值配置：不能按密钥遮住（否则管理员读到的只是占位符）
        assertFalse(SystemSettingController.isSensitiveKey("security.passwordExpiryDays"));
        assertFalse(SystemSettingController.isSensitiveKey("security.auth.token-expiration-ms"));
        SystemSetting expiry = setting("security.passwordExpiryDays", "90", "security");
        assertEquals("90", SystemSettingController.masked(expiry).getSettingValue());
        SystemSetting ttl = setting("security.auth.token-expiration-ms", "604800000", "security");
        assertEquals("604800000", SystemSettingController.masked(ttl).getSettingValue());

        // 只放行这几个确切的键：同前缀的其它键仍按密钥处理
        assertTrue(SystemSettingController.isSensitiveKey("security.passwordExpiryDays.secret"));
        assertTrue(SystemSettingController.isSensitiveKey("security.auth.token-expiration-ms.bak"));
        assertTrue(SystemSettingController.isSensitiveKey("vuln-ops.sync-token"));
    }

    private static void authenticate(String... authorities) {
        java.util.List<SimpleGrantedAuthority> granted = new java.util.ArrayList<>();
        for (String authority : authorities) {
            granted.add(new SimpleGrantedAuthority(authority));
        }
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken("someone", "n/a", granted));
    }

    private static SystemSetting setting(String key, String value, String type) {
        SystemSetting setting = new SystemSetting();
        setting.setSettingKey(key);
        setting.setSettingValue(value);
        setting.setSettingType(type);
        setting.setDescription("d");
        setting.setEnabled(true);
        return setting;
    }
}
