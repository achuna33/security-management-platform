package com.audit.service;

import com.audit.model.User;
import com.audit.repository.UserRepository;
import com.audit.util.RoleConstants;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class UserServiceTest {

    @Mock
    private UserRepository userRepository;
    @Mock
    private PasswordEncoder passwordEncoder;
    @Mock
    private RoleService roleService;

    @InjectMocks
    private UserService userService;

    @Test
    void createManagedUserNormalizesRoleAndAppliesDefaults() {
        User user = new User();
        user.setUsername("tester");
        user.setPassword("secret");
        user.setRole("DEVELOPER");
        when(passwordEncoder.encode("secret")).thenReturn("$2a$10$encoded");
        when(roleService.normalizeExistingRole("DEVELOPER")).thenReturn(RoleConstants.DEVELOPER);
        when(userRepository.save(any(User.class))).thenAnswer(invocation -> {
            User saved = invocation.getArgument(0);
            saved.setId(10L);
            return saved;
        });

        User saved = userService.createManagedUser(user);

        assertEquals(RoleConstants.DEVELOPER, saved.getRole());
        assertEquals("$2a$10$encoded", saved.getPassword());
        assertEquals(Boolean.TRUE, saved.getForcePasswordChange());
        verify(roleService).applyRoleDefaultsToUser(saved);
    }

    @Test
    void updateManagedUserMarksPasswordChangeRequiredWhenPasswordChanges() {
        User existing = new User();
        existing.setId(1L);
        existing.setRole(RoleConstants.USER);
        existing.setForcePasswordChange(false);
        User update = new User();
        update.setPassword("new-secret");
        when(userRepository.findById(1L)).thenReturn(Optional.of(existing));
        when(passwordEncoder.encode("new-secret")).thenReturn("$2a$10$new-secret");
        when(userRepository.save(any(User.class))).thenAnswer(invocation -> invocation.getArgument(0));

        User saved = userService.updateManagedUser(1L, update);

        assertEquals("$2a$10$new-secret", saved.getPassword());
        assertEquals(Boolean.TRUE, saved.getForcePasswordChange());
    }

    @Test
    void lastSuperAdminCannotBeDemoted() {
        User existing = new User();
        existing.setId(1L);
        existing.setRole(RoleConstants.SUPER_ADMIN);
        User update = new User();
        update.setRole(RoleConstants.USER);
        when(userRepository.findById(1L)).thenReturn(Optional.of(existing));
        when(userRepository.countByRoleIgnoreCase(RoleConstants.SUPER_ADMIN)).thenReturn(1L);

        assertThrows(IllegalArgumentException.class, () ->
                userService.updateManagedUser(1L, update));

        verify(userRepository, never()).save(any(User.class));
        verify(roleService, never()).applyRoleDefaultsToUser(any(User.class));
    }

    @Test
    void lastSuperAdminCannotBeDeleted() {
        User existing = new User();
        existing.setId(1L);
        existing.setRole(RoleConstants.SUPER_ADMIN);
        when(userRepository.findById(1L)).thenReturn(Optional.of(existing));
        when(userRepository.countByRoleIgnoreCase(RoleConstants.SUPER_ADMIN)).thenReturn(1L);

        assertThrows(IllegalArgumentException.class, () -> userService.delete(1L));

        verify(userRepository, never()).deleteById(1L);
    }
}
