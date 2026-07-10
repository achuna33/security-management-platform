package com.audit.service;

import com.audit.model.Permission;
import com.audit.model.User;
import com.audit.model.UserPermission;
import com.audit.repository.PermissionRepository;
import com.audit.repository.UserPermissionRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Date;
import java.util.List;
import java.util.stream.Collectors;

@Service
public class PermissionService {
    @Autowired
    private PermissionRepository permissionRepository;
    
    @Autowired
    private UserPermissionRepository userPermissionRepository;
    
    // 获取所有权限
    public List<Permission> getAllPermissions() {
        return permissionRepository.findAll();
    }
    
    // 根据用户ID获取用户拥有的权限
    public List<Permission> getPermissionsByUserId(Long userId) {
        List<UserPermission> userPermissions = userPermissionRepository.findByUserId(userId);
        return userPermissions.stream()
                .map(UserPermission::getPermission)
                .collect(Collectors.toList());
    }
    
    // 分配权限给用户
    @Transactional
    public void assignPermissionsToUser(User user, List<Long> permissionIds) {
        // 先删除用户现有的权限
        userPermissionRepository.deleteByUserId(user.getId());
        
        // 再添加新的权限
        if (permissionIds != null && !permissionIds.isEmpty()) {
            for (Long permissionId : permissionIds) {
                Permission permission = permissionRepository.findById(permissionId)
                        .orElseThrow(() -> new RuntimeException("Permission not found"));
                
                UserPermission userPermission = new UserPermission();
                userPermission.setUser(user);
                userPermission.setPermission(permission);
                userPermission.setCreatedAt(new Date());
                
                userPermissionRepository.save(userPermission);
            }
        }
    }
    
    // 初始化权限数据
    public void initPermissions() {
        // 检查是否已有权限数据
        if (permissionRepository.count() > 0) {
            return;
        }
        
        // 定义权限数据
        Permission[] permissions = {
            new Permission(null, "仪表盘", "dashboard", "/dashboard", null, 1, "Dashboard"),
            new Permission(null, "漏洞管理", "vulnerabilities", "/vulnerabilities", null, 2, "Security"),
            new Permission(null, "漏洞审批", "vulnerabilities", "/vulnerability-approvals", null, 3, "Security"),
            new Permission(null, "审计项目", "projects", "/projects", null, 4, "Task"),
            new Permission(null, "应用系统", "systems", "/systems", null, 5, "Domain"),
            new Permission(null, "应用系统列表", "systems", "/systems", "systems", 1, "Domain"),
            new Permission(null, "业务线管理", "systems", "/systems/business-lines", "systems", 2, "Business"),
            new Permission(null, "需求评审", "requirements", "/requirements", null, 6, "Description"),
            new Permission(null, "安全设计模板", "security-designs", "/security-designs", null, 7, "Security"),
            new Permission(null, "事项管理", "tasks", "/tasks", null, 8, "Task"),
            new Permission(null, "审计报告", "reports", "/reports/create", null, 9, "FileCopy"),
            new Permission(null, "AI 助手", "ai-assistant", "/ai-assistant", null, 10, "SmartToy"),
            new Permission(null, "个人文件夹", "files", "/files", null, 11, "Folder"),
            new Permission(null, "用户管理", "users", "/users", null, 13, "People"),
            new Permission(null, "角色管理", "roles", "/roles", null, 12, "AdminPanelSettings"),
            new Permission(null, "平台设置", "system", "/system", null, 14, "Settings"),
            new Permission(null, "OWASP Top 10", "owasp-top10", "/system/owasp-top10", "system", 1, "BugReport"),
            new Permission(null, "SLA 策略", "system", "/system/sla-policies", "system", 2, "Schedule"),
            new Permission(null, "报告模板", "templates", "/system/templates", "system", 3, "Description"),
            new Permission(null, "Coding 集成", "coding-config", "/system/coding-config", "system", 4, "Settings"),
            new Permission(null, "邮件通知", "mail-config", "/system/mail-config", "system", 5, "Email"),
            new Permission(null, "操作日志", "logs", "/logs", "system", 6, "Article"),
            new Permission(null, "个人信息", "profile", "/profile", "system", 7, "AccountCircle")
        };
        
        // 保存权限数据
        for (Permission permission : permissions) {
            permissionRepository.save(permission);
        }
    }
}
