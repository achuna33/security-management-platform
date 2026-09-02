package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.exception.GlobalExceptionHandler;
import com.codeaudit.code_audit_backend.service.RbacService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@ExtendWith(MockitoExtension.class)
class RbacControllerTest {

    @Mock
    private RbacService rbacService;

    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders
                .standaloneSetup(new RbacController(rbacService))
                .setControllerAdvice(new GlobalExceptionHandler())
                .build();
    }

    @Test
    void updateMenus_shouldRejectMissingItems() throws Exception {
        mockMvc.perform(put("/api/rbac/roles/ADMIN/menus")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value("items 不能为空"));
    }

    @Test
    void updateMenus_shouldRejectMalformedRequestBody() throws Exception {
        mockMvc.perform(put("/api/rbac/roles/ADMIN/menus")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("[\"dashboard\"]"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value("请求体格式错误，请提交 JSON 对象"));
    }

    @Test
    void updateMenus_shouldExposeServiceValidationAsBadRequest() throws Exception {
        when(rbacService.updateRoleMenus(eq("ADMIN"), anyList(), eq("system")))
                .thenThrow(new IllegalArgumentException("菜单不存在或已禁用: missing"));

        mockMvc.perform(put("/api/rbac/roles/ADMIN/menus")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"items\":[\"missing\"]}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value("菜单不存在或已禁用: missing"));
    }
}
