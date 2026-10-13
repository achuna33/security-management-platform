package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.dto.AiProviderEntryDTO;
import com.codeaudit.code_audit_backend.exception.GlobalExceptionHandler;
import com.codeaudit.code_audit_backend.service.aiprovider.AiProviderRegistryService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mockito;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.config.annotation.method.configuration.EnableGlobalMethodSecurity;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.junit.jupiter.SpringExtension;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * 校验 {@link AiProviderRegistryController} 的 @PreAuthorize（ADMIN/SUPER_ADMIN）
 * 与密钥脱敏回显（明文查看仅 SUPER_ADMIN）。{@link GlobalExceptionHandler} 把 AccessDeniedException 映射为 403。
 */
@ExtendWith(SpringExtension.class)
@ContextConfiguration(classes = AiProviderRegistryControllerSecurityTest.SecurityTestConfig.class)
class AiProviderRegistryControllerSecurityTest {

    @Configuration
    @EnableGlobalMethodSecurity(prePostEnabled = true, proxyTargetClass = true)
    static class SecurityTestConfig {
        @Bean
        AiProviderRegistryService registryService() {
            return Mockito.mock(AiProviderRegistryService.class);
        }

        @Bean
        AiProviderRegistryController registryController(AiProviderRegistryService registryService) {
            return new AiProviderRegistryController(registryService);
        }
    }

    @Autowired
    private AiProviderRegistryController controller;

    @Autowired
    private AiProviderRegistryService registryService;

    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        AiProviderEntryDTO entry = new AiProviderEntryDTO();
        entry.setId(1L);
        entry.setEntryName("测试条目");
        entry.setProtocol("OPENAI_COMPATIBLE");
        entry.setEndpoint("https://api.example.com/v1");
        entry.setApiKeyConfigured(true);
        entry.setApiKeyMasked("sk-****abcd");
        entry.setBoundPurposes(new ArrayList<>());
        when(registryService.listEntries()).thenReturn(Collections.singletonList(entry));
        when(registryService.getEntry(anyLong())).thenReturn(entry);
        when(registryService.createEntry(any())).thenReturn(entry);
        when(registryService.updateEntry(anyLong(), any())).thenReturn(entry);
        when(registryService.listBindings()).thenReturn(new ArrayList<>());
        mockMvc = MockMvcBuilders.standaloneSetup(controller)
                .setControllerAdvice(new GlobalExceptionHandler())
                .build();
    }

    @AfterEach
    void clearSecurity() {
        SecurityContextHolder.clearContext();
    }

    @Test
    void adminCanListEntries() throws Exception {
        authenticate("ROLE_ADMIN");
        mockMvc.perform(get("/api/system/ai-providers"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].apiKeyMasked").value("sk-****abcd"))
                .andExpect(jsonPath("$[0].apiKey").doesNotExist());
    }

    @Test
    void superAdminCanCreateEntry() throws Exception {
        authenticate("ROLE_SUPER_ADMIN");
        mockMvc.perform(post("/api/system/ai-providers")
                        .contentType("application/json")
                        .content("{\"entryName\":\"n\",\"protocol\":\"OPENAI_COMPATIBLE\",\"endpoint\":\"https://e/v1\"}"))
                .andExpect(status().isOk());
    }

    @Test
    void superAdminCanRevealApiKey() throws Exception {
        authenticate("ROLE_SUPER_ADMIN");
        Map<String, Object> reveal = new LinkedHashMap<>();
        reveal.put("apiKeyConfigured", true);
        reveal.put("apiKey", "sk-plain-value");
        when(registryService.revealApiKey(1L)).thenReturn(reveal);
        mockMvc.perform(get("/api/system/ai-providers/1/key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.apiKey").value("sk-plain-value"));
    }

    @Test
    void adminCannotRevealApiKey() throws Exception {
        authenticate("ROLE_ADMIN");
        mockMvc.perform(get("/api/system/ai-providers/1/key")).andExpect(status().isForbidden());
    }

    @Test
    void plainUserGets403OnEveryWriteAndRead() throws Exception {
        authenticate("ROLE_USER");
        mockMvc.perform(get("/api/system/ai-providers")).andExpect(status().isForbidden());
        mockMvc.perform(post("/api/system/ai-providers")
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isForbidden());
        mockMvc.perform(put("/api/system/ai-providers/1")
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isForbidden());
        mockMvc.perform(delete("/api/system/ai-providers/1")).andExpect(status().isForbidden());
        mockMvc.perform(get("/api/system/ai-providers/1/key")).andExpect(status().isForbidden());
        mockMvc.perform(get("/api/system/ai-providers/purpose-bindings")).andExpect(status().isForbidden());
        mockMvc.perform(put("/api/system/ai-providers/purpose-bindings/AUDIT_LLM")
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isForbidden());
    }

    @Test
    void authoritylessTokenGets403() throws Exception {
        TestingAuthenticationToken auth = new TestingAuthenticationToken("tester", "n");
        auth.setAuthenticated(true);
        SecurityContextHolder.getContext().setAuthentication(auth);
        mockMvc.perform(get("/api/system/ai-providers")).andExpect(status().isForbidden());
    }

    private static void authenticate(String authority) {
        TestingAuthenticationToken auth = new TestingAuthenticationToken("tester", "n", authority);
        auth.setAuthenticated(true);
        SecurityContextHolder.getContext().setAuthentication(auth);
    }
}
