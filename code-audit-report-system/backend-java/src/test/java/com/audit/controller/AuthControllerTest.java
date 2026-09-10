package com.audit.controller;

import com.audit.model.User;
import com.audit.passwordaudit.service.PasswordDictionaryManagementService;
import com.audit.service.AuthService;
import com.audit.service.UserService;
import com.audit.util.UserDtoMapper;
import java.lang.reflect.Method;
import java.lang.reflect.Constructor;
import java.util.Collections;
import java.util.HashSet;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.crypto.password.PasswordEncoder;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AuthControllerTest {

    @Mock
    private AuthService authService;
    @Mock
    private UserService userService;
    @Mock
    private UserDtoMapper userDtoMapper;
    @Mock
    private PasswordEncoder passwordEncoder;
    @Mock
    private PasswordDictionaryManagementService passwordDictionaryManagementService;

    @InjectMocks
    private AuthController authController;

    @Test
    void changePasswordRejectsWeakPasswordFromDictionary() throws Exception {
        User user = new User();
        user.setPassword("$2a$10$current");
        Object request = changePasswordRequest("old-secret", "123456");
        when(passwordEncoder.matches("old-secret", user.getPassword())).thenReturn(true);
        when(passwordEncoder.matches("123456", user.getPassword())).thenReturn(false);
        when(passwordDictionaryManagementService.loadCurrentPasswordSet())
                .thenReturn(Collections.singleton("123456"));

        ResponseEntity<?> response = invokeChangePassword(user, request);

        assertEquals(HttpStatus.BAD_REQUEST, response.getStatusCode());
        // TODO-017：失败体升级为平台标准六字段
        assertTrue(response.getBody() instanceof java.util.Map, "失败体应为标准 JSON 对象");
        java.util.Map<?, ?> body = (java.util.Map<?, ?>) response.getBody();
        assertEquals(Boolean.FALSE, body.get("success"));
        assertEquals("VALIDATION_FAILED", body.get("errorCode"));
        assertEquals("新密码命中弱口令字典，请重新修改", body.get("message"));
        assertEquals(Boolean.FALSE, body.get("retryable"));
        assertNotNull(body.get("requestId"));
        verify(userService, never()).save(user);
    }

    @Test
    void changePasswordAcceptsPasswordNotInWeakDictionary() throws Exception {
        User user = new User();
        user.setPassword("$2a$10$current");
        user.setForcePasswordChange(true);
        Object request = changePasswordRequest("old-secret", "Strong-Password-2026!");
        when(passwordEncoder.matches("old-secret", user.getPassword())).thenReturn(true);
        when(passwordEncoder.matches("Strong-Password-2026!", user.getPassword())).thenReturn(false);
        when(passwordDictionaryManagementService.loadCurrentPasswordSet())
                .thenReturn(new HashSet<>(Collections.singletonList("123456")));
        when(passwordEncoder.encode("Strong-Password-2026!")).thenReturn("$2a$10$new");

        ResponseEntity<?> response = invokeChangePassword(user, request);

        assertEquals(HttpStatus.OK, response.getStatusCode());
        assertEquals("$2a$10$new", user.getPassword());
        assertFalse(Boolean.TRUE.equals(user.getForcePasswordChange()));
        verify(userService).save(user);
    }

    private ResponseEntity<?> invokeChangePassword(User user, Object request) throws Exception {
        Method method = AuthController.class.getMethod("changePassword", User.class, request.getClass());
        return (ResponseEntity<?>) method.invoke(authController, user, request);
    }

    private Object changePasswordRequest(String oldPassword, String newPassword) throws Exception {
        Class<?> requestClass = Class.forName("com.audit.controller.AuthController$ChangePasswordRequest");
        Constructor<?> constructor = requestClass.getDeclaredConstructor();
        constructor.setAccessible(true);
        Object request = constructor.newInstance();
        Method setOldPassword = requestClass.getDeclaredMethod("setOldPassword", String.class);
        Method setNewPassword = requestClass.getDeclaredMethod("setNewPassword", String.class);
        setOldPassword.setAccessible(true);
        setNewPassword.setAccessible(true);
        setOldPassword.invoke(request, oldPassword);
        setNewPassword.invoke(request, newPassword);
        return request;
    }
}
