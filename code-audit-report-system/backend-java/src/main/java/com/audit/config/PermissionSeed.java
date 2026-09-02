package com.audit.config;

import com.audit.service.PermissionService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.CommandLineRunner;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

@Component
@Order(10)
public class PermissionSeed implements CommandLineRunner {
    @Autowired
    private PermissionService permissionService;
    
    @Override
    public void run(String... args) throws Exception {
        // 初始化权限数据
        permissionService.initPermissions();
    }
}
