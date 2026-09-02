package com.audit.config;

import com.audit.model.Role;
import com.audit.repository.RoleRepository;
import com.audit.service.RoleCapabilityCache;
import com.audit.util.RoleCapability;
import com.audit.util.RoleConstants;
import com.audit.util.RoleDefaults;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.CommandLineRunner;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.util.Date;
import java.util.Objects;

/**
 * Ensures built-in roles exist when Flyway is not enabled (ddl-auto=update).
 */
@Component
@Order(15)
public class RoleCatalogSeed implements CommandLineRunner {

    private static final Logger logger = LoggerFactory.getLogger(RoleCatalogSeed.class);

    private final RoleRepository roleRepository;
    private final RoleCapabilityCache roleCapabilityCache;

    public RoleCatalogSeed(RoleRepository roleRepository, RoleCapabilityCache roleCapabilityCache) {
        this.roleRepository = roleRepository;
        this.roleCapabilityCache = roleCapabilityCache;
    }

    @Override
    @Transactional
    public void run(String... args) {
        seedBuiltin(RoleConstants.SUPER_ADMIN);
        seedBuiltin(RoleConstants.CODE_AUDITOR);
        seedBuiltin(RoleConstants.PENETRATION_TESTER);
        seedBuiltin(RoleConstants.DEVELOPER);
        seedBuiltin(RoleConstants.USER);
        roleCapabilityCache.refresh();
    }

    private void seedBuiltin(String code) {
        Role role = roleRepository.findByCodeIgnoreCase(code).orElse(null);
        String name = RoleDefaults.ROLE_NAMES.getOrDefault(code, code);
        String description = RoleDefaults.ROLE_DESCRIPTIONS.getOrDefault(code, "");
        String capability = RoleCapability.forBuiltinRole(code);
        if (role != null) {
            boolean changed = false;
            if (!Objects.equals(role.getName(), name)) {
                role.setName(name);
                changed = true;
            }
            if (!Objects.equals(role.getDescription(), description)) {
                role.setDescription(description);
                changed = true;
            }
            if (!Objects.equals(role.getCapability(), capability)) {
                role.setCapability(capability);
                changed = true;
            }
            if (!role.isBuiltin()) {
                role.setBuiltin(true);
                changed = true;
            }
            if (changed) {
                role.setUpdatedAt(new Date());
                roleRepository.save(role);
                logger.info("Updated built-in role metadata {}", code);
            }
            return;
        }
        role = new Role();
        role.setCode(code);
        role.setName(name);
        role.setDescription(description);
        role.setCapability(capability);
        role.setBuiltin(true);
        role.setCreatedAt(new Date());
        role.setUpdatedAt(new Date());
        roleRepository.save(role);
        logger.info("Seeded built-in role {}", code);
    }
}
