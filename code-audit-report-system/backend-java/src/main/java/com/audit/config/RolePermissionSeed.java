package com.audit.config;

import com.audit.service.RoleService;
import org.springframework.boot.CommandLineRunner;
import org.springframework.stereotype.Component;

@Component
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
