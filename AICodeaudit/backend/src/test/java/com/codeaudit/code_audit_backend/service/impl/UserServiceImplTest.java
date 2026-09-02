package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.model.User;
import com.codeaudit.code_audit_backend.repository.RoleRepository;
import com.codeaudit.code_audit_backend.repository.UserRepository;
import com.codeaudit.code_audit_backend.security.AuthCacheInvalidator;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.password.PasswordEncoder;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class UserServiceImplTest {

    @Mock
    private UserRepository userRepository;
    @Mock
    private RoleRepository roleRepository;
    @Mock
    private PasswordEncoder passwordEncoder;
    @Mock
    private AuthCacheInvalidator authCacheInvalidator;

    private UserServiceImpl userService;

    @BeforeEach
    void setUp() {
        userService = new UserServiceImpl(userRepository, roleRepository, passwordEncoder, authCacheInvalidator);
    }

    @Test
    void registerUserReportsDuplicateEmailInChinese() {
        User request = newUser("admin2", "admin@example.com", "secret");
        when(userRepository.findByUsername("admin2")).thenReturn(null);
        when(userRepository.findByEmail("admin@example.com")).thenReturn(new User());

        IllegalArgumentException error = assertThrows(
                IllegalArgumentException.class,
                () -> userService.registerUser(request)
        );

        assertEquals("邮箱已存在", error.getMessage());
        verify(userRepository, never()).save(request);
    }

    @Test
    void registerUserRejectsShortPasswordBeforeRepositoryLookup() {
        User request = newUser("tester", "tester@example.com", "12345");

        IllegalArgumentException error = assertThrows(
                IllegalArgumentException.class,
                () -> userService.registerUser(request)
        );

        assertEquals("密码至少需要 6 个字符", error.getMessage());
        verify(userRepository, never()).findByUsername("tester");
    }

    @Test
    void registerUserRejectsLongEmailBeforeRepositoryLookup() {
        String longEmail = repeat("a", 250) + "@example.com";
        User request = newUser("tester", longEmail, "secret");

        IllegalArgumentException error = assertThrows(
                IllegalArgumentException.class,
                () -> userService.registerUser(request)
        );

        assertEquals("邮箱不能超过 255 个字符", error.getMessage());
        verify(userRepository, never()).findByUsername("tester");
    }

    private String repeat(String value, int count) {
        StringBuilder builder = new StringBuilder(value.length() * count);
        for (int i = 0; i < count; i++) {
            builder.append(value);
        }
        return builder.toString();
    }

    private User newUser(String username, String email, String password) {
        User user = new User();
        user.setUsername(username);
        user.setEmail(email);
        user.setPassword(password);
        user.setRoleCode("USER");
        return user;
    }
}
