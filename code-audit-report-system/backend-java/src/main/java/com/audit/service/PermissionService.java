package com.audit.service;

import com.audit.model.Permission;
import com.audit.model.User;
import com.audit.model.UserPermission;
import com.audit.repository.PermissionRepository;
import com.audit.repository.UserPermissionRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

@Service
public class PermissionService {
    @Autowired
    private PermissionRepository permissionRepository;
    
    @Autowired
    private UserPermissionRepository userPermissionRepository;

    @Autowired
    private PermissionExpansionService permissionExpansionService;
    
    // 获取所有权限
    public List<Permission> getAllPermissions() {
        return permissionRepository.findAll(
                Sort.by(Sort.Order.asc("parentCode"), Sort.Order.asc("orderNum"), Sort.Order.asc("id")));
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
        if (user == null || user.getId() == null) {
            throw new IllegalArgumentException("用户不能为空");
        }

        Set<Long> uniqueIds = permissionIds == null
                ? Collections.emptySet()
                : permissionIds.stream()
                        .filter(java.util.Objects::nonNull)
                        .collect(Collectors.toCollection(HashSet::new));
        List<Long> expandedIds = permissionExpansionService.expandPermissionIds(uniqueIds);
        List<Permission> permissions = expandedIds.isEmpty()
                ? Collections.emptyList()
                : permissionRepository.findAllById(expandedIds);
        if (permissions.size() != expandedIds.size()) {
            Set<Long> foundIds = permissions.stream().map(Permission::getId).collect(Collectors.toSet());
            Set<Long> missingIds = new HashSet<>(expandedIds);
            missingIds.removeAll(foundIds);
            throw new IllegalArgumentException("权限不存在: " + missingIds);
        }

        userPermissionRepository.deleteByUserId(user.getId());
        userPermissionRepository.flush();
        if (permissions.isEmpty()) {
            return;
        }

        Date createdAt = new Date();
        List<UserPermission> mappings = permissions.stream()
                .map(permission -> {
                    UserPermission userPermission = new UserPermission();
                    userPermission.setUser(user);
                    userPermission.setPermission(permission);
                    userPermission.setCreatedAt(createdAt);
                    return userPermission;
                })
                .collect(Collectors.toList());
        userPermissionRepository.saveAll(mappings);
    }
    
    // 初始化权限数据
    @Transactional
    public void initPermissions() {
        List<Permission> catalog = Arrays.asList(
            new Permission(null, "仪表盘", "dashboard", "/dashboard", null, 1, "Dashboard"),
            new Permission(null, "我的漏洞", "vulnerabilities-my", "/vulnerabilities/my", null, 2, "Assignment"),
            new Permission(null, "漏洞管理", "vulnerabilities", "/vulnerabilities", null, 2, "Security"),
            new Permission(null, "漏洞导入", "vulnerabilities-import", "", "vulnerabilities", 10, "Upload"),
            new Permission(null, "漏洞导出", "vulnerabilities-export", "", "vulnerabilities", 11, "Download"),
            new Permission(null, "新建漏洞", "vulnerabilities-create", "", "vulnerabilities", 12, "Add"),
            new Permission(null, "编辑漏洞", "vulnerabilities-edit", "", "vulnerabilities", 13, "Edit"),
            new Permission(null, "删除漏洞", "vulnerabilities-delete", "", "vulnerabilities", 14, "Delete"),
            new Permission(null, "指派漏洞", "vulnerabilities-assign", "", "vulnerabilities", 15, "AssignmentInd"),
            new Permission(null, "漏洞状态流转", "vulnerabilities-transition", "", "vulnerabilities", 16, "SyncAlt"),
            new Permission(null, "提交修复", "vulnerabilities-submit-fix", "", "vulnerabilities", 17, "Build"),
            new Permission(null, "忽略漏洞", "vulnerabilities-ignore", "", "vulnerabilities", 18, "Block"),
            new Permission(null, "审批漏洞申请", "vulnerabilities-approve", "", "vulnerabilities", 19, "Approval"),
            new Permission(null, "关闭漏洞", "vulnerabilities-close", "", "vulnerabilities", 20, "TaskAlt"),
            new Permission(null, "确认非漏洞并关闭", "vulnerabilities-close-non-vulnerability", "", "vulnerabilities", 21, "Cancel"),
            new Permission(null, "查看全部来源", "vulnerabilities-view-all", "", "vulnerabilities", 30, "ViewList"),
            new Permission(null, "查看代码审计漏洞", "vulnerabilities-view-code-audit", "", "vulnerabilities", 31, "Code"),
            new Permission(null, "查看渗透测试漏洞", "vulnerabilities-view-penetration-test", "", "vulnerabilities", 32, "BugReport"),
            new Permission(null, "查看监控分析漏洞", "vulnerabilities-view-monitoring", "", "vulnerabilities", 33, "Monitor"),
            new Permission(null, "查看漏洞扫描", "vulnerabilities-view-scan", "", "vulnerabilities", 34, "RadarChart"),
            new Permission(null, "查看 SCA 组件漏洞", "vulnerabilities-view-sca", "", "vulnerabilities", 35, "Layers"),
            new Permission(null, "查看其他来源漏洞", "vulnerabilities-view-other", "", "vulnerabilities", 36, "MoreHoriz"),
            new Permission(null, "漏洞审批", "vulnerability-approvals", "/vulnerability-approvals", null, 3, "Approval"),
            new Permission(null, "审计项目", "projects", "/projects", null, 4, "Task"),
            new Permission(null, "创建审计项目", "projects-create", "", "projects", 10, "Add"),
            new Permission(null, "编辑审计项目", "projects-edit", "", "projects", 11, "Edit"),
            new Permission(null, "删除审计项目", "projects-delete", "", "projects", 12, "Delete"),
            new Permission(null, "资产管理", "systems", "", null, 5, "Domain"),
            new Permission(null, "应用系统列表", "systems-list", "/systems", "systems", 1, "Domain"),
            new Permission(null, "主机资产", "host-assets-list", "/assets/hosts", "systems", 2, "Database"),
            new Permission(null, "业务线管理", "business-lines", "/systems/business-lines", "systems", 3, "Business"),
            new Permission(null, "新建系统/子系统", "systems-create", "", "systems-list", 10, "Add"),
            new Permission(null, "编辑系统/子系统", "systems-edit", "", "systems-list", 11, "Edit"),
            new Permission(null, "删除系统/子系统", "systems-delete", "", "systems-list", 12, "Delete"),
            new Permission(null, "新增导入系统", "systems-import-create", "", "systems-list", 13, "Upload"),
            new Permission(null, "覆盖导入系统", "systems-import-overwrite", "", "systems-list", 14, "PublishedWithChanges"),
            new Permission(null, "推送随影·代码审计系统", "systems-push-sast", "", "systems-list", 15, "CloudUpload"),
            new Permission(null, "新增导入主机资产", "host-assets-import-create", "", "host-assets-list", 10, "Upload"),
            new Permission(null, "覆盖导入主机资产", "host-assets-import-overwrite", "", "host-assets-list", 11, "PublishedWithChanges"),
            new Permission(null, "需求评审", "requirements", "/requirements", null, 6, "Description"),
            new Permission(null, "需求安全设计", "security-designs", "/system/security-rules/design", "system", 1, "Security"),
            new Permission(null, "安全审计任务", "security-audit-tasks", "/security-audit-tasks", null, 8, "Assignment"),
            new Permission(null, "弱口令检测", "password-audits", "/password-audits", null, 9, "Key"),
            new Permission(null, "创建弱口令审计", "password-audits-create", "", "password-audits", 10, "Add"),
            new Permission(null, "取消弱口令审计", "password-audits-cancel", "", "password-audits", 11, "Cancel"),
            new Permission(null, "导出弱口令审计结果", "password-audits-export", "", "password-audits", 12, "Download"),
            new Permission(null, "事项管理", "tasks", "/tasks", null, 8, "Task"),
            new Permission(null, "审计报告", "reports", "/reports", null, 9, "FileCopy"),
            new Permission(null, "报告导出", "reports-export", "", "reports", 10, "FileCopy"),
            new Permission(null, "AI 助手", "ai-assistant", "/ai-assistant", null, 10, "SmartToy"),
            new Permission(null, "个人文件夹", "files", "/files", null, 11, "Folder"),
            new Permission(null, "用户管理", "users", "/users", null, 13, "People"),
            new Permission(null, "管理用户", "users-manage", "", "users", 10, "ManageAccounts"),
            new Permission(null, "角色管理", "roles", "/roles", null, 12, "AdminPanelSettings"),
            new Permission(null, "管理角色权限", "roles-manage", "", "roles", 10, "AdminPanelSettings"),
            new Permission(null, "平台设置", "system", "", null, 14, "Settings"),
            new Permission(null, "OWASP Top 10", "owasp-top10", "/system/security-rules/owasp", "system", 2, "BugReport"),
            new Permission(null, "SLA 策略", "sla-policies", "/system/business-rules/sla", "system", 4, "Schedule"),
            new Permission(null, "管理 SLA 策略", "sla-policies-manage", "", "sla-policies", 10, "EditCalendar"),
            new Permission(null, "文本模板", "templates", "/system/business-rules/templates", "system", 6, "Description"),
            new Permission(null, "管理文本模板", "templates-manage", "", "templates", 10, "EditNote"),
            new Permission(null, "Coding 集成", "coding-config", "/system/integrations/coding", "system", 8, "Settings"),
            new Permission(null, "代码审计集成", "sast-integration-config", "/system/integrations/sast", "system", 7, "Security"),
            new Permission(null, "管理代码审计集成", "sast-integration-config-manage", "", "sast-integration-config", 10, "Settings"),
            new Permission(null, "通知配置", "mail-config", "/system/integrations/notification", "system", 9, "Email"),
            new Permission(null, "管理通知配置", "mail-config-manage", "", "mail-config", 10, "MarkEmailRead"),
            new Permission(null, "操作日志", "logs", "/logs", "system", 10, "Article"),
            new Permission(null, "查看操作日志", "logs-view", "", "logs", 10, "Visibility"),
            new Permission(null, "漏洞标签", "vuln-tags", "/system/business-rules/vuln-tags", "system", 5, "LocalOffer"),
            new Permission(null, "管理漏洞标签", "vuln-tags-manage", "", "vuln-tags", 10, "Edit"),
            new Permission(null, "弱口令字典", "password-dictionary", "/system/security-rules/password-dictionary", "system", 3, "Key"),
            new Permission(null, "管理弱口令字典", "password-dictionary-manage", "", "password-dictionary", 10, "Edit"),
            new Permission(null, "个人信息", "profile", "/profile", "system", 11, "AccountCircle")
        );

        List<Permission> existingPermissions = permissionRepository.findAll();
        Set<Long> claimedIds = new HashSet<>();
        List<Permission> matches = new ArrayList<>(Collections.nCopies(catalog.size(), null));

        for (int i = 0; i < catalog.size(); i++) {
            Permission desired = catalog.get(i);
            Permission match = isActionPermission(desired)
                    ? findCodeMatch(existingPermissions, desired, claimedIds)
                    : findStructuralMatch(existingPermissions, desired, claimedIds);
            matches.set(i, match);
            claim(match, claimedIds);
        }
        for (int i = 0; i < catalog.size(); i++) {
            if (matches.get(i) != null) {
                continue;
            }
            Permission match = findCodeMatch(existingPermissions, catalog.get(i), claimedIds);
            matches.set(i, match);
            claim(match, claimedIds);
        }

        List<Permission> changed = new ArrayList<>();
        for (int i = 0; i < catalog.size(); i++) {
            Permission desired = catalog.get(i);
            Permission existing = matches.get(i);
            if (existing == null) {
                changed.add(desired);
                continue;
            }
            if (!sameMetadata(existing, desired)) {
                existing.setName(desired.getName());
                existing.setCode(desired.getCode());
                existing.setPath(desired.getPath());
                existing.setParentCode(desired.getParentCode());
                existing.setOrderNum(desired.getOrderNum());
                existing.setIcon(desired.getIcon());
                changed.add(existing);
            }
        }
        if (!changed.isEmpty()) {
            permissionRepository.saveAll(changed);
        }
    }

    private Permission findStructuralMatch(
            List<Permission> existingPermissions,
            Permission desired,
            Set<Long> claimedIds) {
        return existingPermissions.stream()
                .filter(permission -> !claimedIds.contains(permission.getId()))
                .filter(permission -> java.util.Objects.equals(permission.getPath(), desired.getPath()))
                .filter(permission -> java.util.Objects.equals(permission.getParentCode(), desired.getParentCode()))
                .min(java.util.Comparator.comparing(
                        Permission::getId,
                        java.util.Comparator.nullsLast(Long::compareTo)))
                .orElse(null);
    }

    private boolean isActionPermission(Permission permission) {
        return permission != null
                && permission.getPath() != null
                && permission.getPath().trim().isEmpty()
                && permission.getParentCode() != null;
    }

    private Permission findCodeMatch(
            List<Permission> existingPermissions,
            Permission desired,
            Set<Long> claimedIds) {
        return existingPermissions.stream()
                .filter(permission -> !claimedIds.contains(permission.getId()))
                .filter(permission -> java.util.Objects.equals(permission.getCode(), desired.getCode()))
                .min(java.util.Comparator.comparing(
                        Permission::getId,
                        java.util.Comparator.nullsLast(Long::compareTo)))
                .orElse(null);
    }

    private void claim(Permission permission, Set<Long> claimedIds) {
        if (permission != null && permission.getId() != null) {
            claimedIds.add(permission.getId());
        }
    }

    private boolean sameMetadata(Permission existing, Permission desired) {
        return java.util.Objects.equals(existing.getName(), desired.getName())
                && java.util.Objects.equals(existing.getCode(), desired.getCode())
                && java.util.Objects.equals(existing.getPath(), desired.getPath())
                && java.util.Objects.equals(existing.getParentCode(), desired.getParentCode())
                && java.util.Objects.equals(existing.getOrderNum(), desired.getOrderNum())
                && java.util.Objects.equals(existing.getIcon(), desired.getIcon());
    }
}
