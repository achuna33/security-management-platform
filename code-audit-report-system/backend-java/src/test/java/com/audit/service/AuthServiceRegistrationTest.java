package com.audit.service;

import com.audit.dto.RegisterRequestDto;
import com.audit.exception.RegistrationDisabledException;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import static org.junit.jupiter.api.Assertions.assertThrows;

class AuthServiceRegistrationTest {

    @Test
    void publicRegistrationIsDisabledByDefault() {
        AuthService authService = new AuthService();
        ReflectionTestUtils.setField(authService, "registrationEnabled", false);
        RegisterRequestDto request = new RegisterRequestDto(
                "new-user", "new-user@example.com", "secret12", null);

        assertThrows(RegistrationDisabledException.class, () -> authService.register(request));
    }
}
