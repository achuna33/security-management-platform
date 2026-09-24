package com.codeaudit.code_audit_backend.config;

import com.codeaudit.code_audit_backend.model.MenuEntity;
import com.codeaudit.code_audit_backend.model.PermissionEntity;
import com.codeaudit.code_audit_backend.model.RoleMenuEntity;
import com.codeaudit.code_audit_backend.model.RolePermissionEntity;
import com.codeaudit.code_audit_backend.repository.MenuRepository;
import com.codeaudit.code_audit_backend.repository.PermissionRepository;
import com.codeaudit.code_audit_backend.repository.RoleMenuRepository;
import com.codeaudit.code_audit_backend.repository.RolePermissionRepository;
import com.codeaudit.code_audit_backend.repository.RoleRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/** Adds the read-only Agent record capability without resetting existing RBAC grants. */
@Component
@Order(Integer.MAX_VALUE)
@RequiredArgsConstructor
public class AgentRecordRbacInitializer implements ApplicationRunner {
    private static final String MENU = "agent_records";
    private static final String PERMISSION = "finding:evidence:view";

    private final MenuRepository menuRepository;
    private final PermissionRepository permissionRepository;
    private final RoleRepository roleRepository;
    private final RoleMenuRepository roleMenuRepository;
    private final RolePermissionRepository rolePermissionRepository;

    @Override
    @Transactional
    public void run(ApplicationArguments args) {
        if (!menuRepository.findByMenuKey(MENU).isPresent()) {
            MenuEntity menu = new MenuEntity();
            menu.setMenuKey(MENU);
            menu.setMenuName("Agent 记录");
            menu.setPath("/agent-records");
            menu.setSortOrder(5);
            menu.setEnabled(true);
            menuRepository.save(menu);
        }
        if (!permissionRepository.findByPermissionCode(PERMISSION).isPresent()) {
            PermissionEntity permission = new PermissionEntity();
            permission.setPermissionCode(PERMISSION);
            permission.setPermissionName("查看漏洞证据");
            permission.setEnabled(true);
            permissionRepository.save(permission);
        }
        // Existing roles keep their explicit grants; bootstrap roles receive the new read-only capability.
        for (String role : new String[]{"SUPER_ADMIN", "ADMIN"}) {
            if (!roleRepository.findByRoleCode(role).isPresent()) continue;
            if (roleMenuRepository.findByRoleCode(role).stream().noneMatch(item -> MENU.equals(item.getMenuKey()))) {
                RoleMenuEntity grant = new RoleMenuEntity();
                grant.setRoleCode(role);
                grant.setMenuKey(MENU);
                roleMenuRepository.save(grant);
            }
            if (rolePermissionRepository.findByRoleCode(role).stream()
                    .noneMatch(item -> PERMISSION.equals(item.getPermissionCode()))) {
                RolePermissionEntity grant = new RolePermissionEntity();
                grant.setRoleCode(role);
                grant.setPermissionCode(PERMISSION);
                rolePermissionRepository.save(grant);
            }
        }
    }
}
