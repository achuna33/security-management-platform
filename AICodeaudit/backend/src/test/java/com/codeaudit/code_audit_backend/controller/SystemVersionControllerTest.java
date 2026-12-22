package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.dto.SystemVersionDTO;
import com.codeaudit.code_audit_backend.exception.GlobalExceptionHandler;
import com.codeaudit.code_audit_backend.service.SystemVersionService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.config.annotation.method.configuration.EnableGlobalMethodSecurity;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.junit.jupiter.SpringExtension;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * /api/system/version：响应体字段与访问口径（任意已登录角色可读，匿名不可读）。
 */
@ExtendWith(SpringExtension.class)
@ContextConfiguration(classes = SystemVersionControllerTest.SecurityTestConfig.class)
class SystemVersionControllerTest {

    @Configuration
    @EnableGlobalMethodSecurity(prePostEnabled = true, proxyTargetClass = true)
    static class SecurityTestConfig {
        @Bean
        SystemVersionService systemVersionService() {
            return mock(SystemVersionService.class);
        }

        @Bean
        SystemVersionController systemVersionController(SystemVersionService systemVersionService) {
            return new SystemVersionController(systemVersionService);
        }
    }

    @Autowired
    private SystemVersionController controller;

    @Autowired
    private SystemVersionService systemVersionService;

    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        SystemVersionDTO body = new SystemVersionDTO();
        body.setArtifact("code-audit-backend");
        body.setVersion("2026.11-TEST");
        body.setBuildTime("2026-12-22T10:00:00");
        when(systemVersionService.resolve()).thenReturn(body);
        mockMvc = MockMvcBuilders.standaloneSetup(controller)
                .setControllerAdvice(new GlobalExceptionHandler())
                .build();
    }

    @AfterEach
    void clearSecurity() {
        SecurityContextHolder.clearContext();
    }

    @Test
    void returnsVersionPayloadForAnyAuthenticatedUser() throws Exception {
        authenticate("ROLE_USER");
        mockMvc.perform(get("/api/system/version").accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.artifact").value("code-audit-backend"))
                .andExpect(jsonPath("$.version").value("2026.11-TEST"))
                .andExpect(jsonPath("$.buildTime").value("2026-12-22T10:00:00"));
    }

    @Test
    void anonymousUserReturns403() throws Exception {
        // 安全过滤链会给未登录请求放入匿名 Authentication（生产环境在此之前已被入口点拦下），这里验证口径本身
        SecurityContextHolder.getContext().setAuthentication(new AnonymousAuthenticationToken(
                "version-test-key", "anonymousUser", AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS")));
        mockMvc.perform(get("/api/system/version"))
                .andExpect(status().isForbidden());
    }

    private static void authenticate(String authority) {
        TestingAuthenticationToken auth = new TestingAuthenticationToken("tester", "n", authority);
        auth.setAuthenticated(true);
        SecurityContextHolder.getContext().setAuthentication(auth);
    }
}
