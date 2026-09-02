package com.audit.config;

import com.audit.model.User;
import com.audit.repository.UserRepository;
import com.audit.service.RoleService;
import com.audit.util.RoleConstants;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.CommandLineRunner;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

import java.util.Locale;

/**
 * Normalizes roles created by older releases after the permission catalog and role defaults exist.
 */
@Component
@Order(30)
public class UserRoleDataFix implements CommandLineRunner {

    private static final Logger logger = LoggerFactory.getLogger(UserRoleDataFix.class);

    private final UserRepository userRepository;
    private final RoleService roleService;

    public UserRoleDataFix(UserRepository userRepository, RoleService roleService) {
        this.userRepository = userRepository;
        this.roleService = roleService;
    }

    @Override
    public void run(String... args) {
        int updated = 0;
        for (User user : userRepository.findAll()) {
            String normalized = normalizeLegacyRole(user);
            if (normalized == null || normalized.equals(user.getRole())) {
                continue;
            }
            user.setRole(normalized);
            User saved = userRepository.save(user);
            roleService.applyRoleDefaultsToUser(saved);
            updated++;
        }
        if (updated > 0) {
            logger.info("Normalized {} legacy user role(s)", updated);
        }
    }

    private String normalizeLegacyRole(User user) {
        if (user == null || user.getRole() == null) {
            return RoleConstants.USER;
        }
        String role = user.getRole().trim().toLowerCase(Locale.ROOT);
        if (roleService.roleExists(role)) {
            return roleService.normalizeExistingRole(role);
        }
        if ("admin".equals(role)) {
            return "admin".equalsIgnoreCase(user.getUsername())
                    ? RoleConstants.SUPER_ADMIN
                    : RoleConstants.CODE_AUDITOR;
        }
        if ("viewer".equals(role) || "view".equals(role) || "read_only".equals(role)) {
            return RoleConstants.USER;
        }
        logger.warn("Unknown legacy role '{}' for user {}; normalized to user", user.getRole(), user.getUsername());
        return RoleConstants.USER;
    }
}
