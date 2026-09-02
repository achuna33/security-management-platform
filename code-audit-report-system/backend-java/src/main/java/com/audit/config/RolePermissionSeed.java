package com.audit.config;

import com.audit.service.RoleService;
import org.springframework.boot.CommandLineRunner;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

@Component
@Order(20)
public class RolePermissionSeed implements CommandLineRunner {

    private final RoleService roleService;

    public RolePermissionSeed(RoleService roleService) {
        this.roleService = roleService;
    }

    @Override
    public void run(String... args) {
        roleService.seedDefaultsIfMissing();
    }
}
