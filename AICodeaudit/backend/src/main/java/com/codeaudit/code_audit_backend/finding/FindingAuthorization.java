package com.codeaudit.code_audit_backend.finding;

import lombok.RequiredArgsConstructor;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;

/**
 * 台账处置写接口的服务端权限（结果体验重做，补设计文档 §8.2 登记的 P1 缺口）。
 *
 * <p>此前状态/指派/评论/批量/采纳建议/复核这些端点只要求登录，权限只在前端门控——直接调接口即可绕过。
 * 现由方法级 {@code @PreAuthorize("@findingAuthz.canUpdate()")} / {@code canDelete()} 校验：
 * 要求 {@code ROLE_SUPER_ADMIN} 或对应的 {@code perm:vulnerability:*} 权限。</p>
 *
 * <p>超级管理员显式放行：它的权限码集合来自库里全部启用的权限行，正常包含这两个 perm；显式认 ROLE
 * 是为了不依赖权限行是否被停用。读接口（列表、详情、流水、评论列表、可指派用户）不经本类，登录即可读。</p>
 *
 * <p>开关 {@code finding.server-authorization-enabled}（默认开）：关闭时恒为 true，回到只要求登录的旧行为，
 * 仅作应急回退。Bean 名 findingAuthz 与 SpEL 引用一致。</p>
 */
@Component("findingAuthz")
@RequiredArgsConstructor
public class FindingAuthorization {

    public static final String ROLE_SUPER_ADMIN = "ROLE_SUPER_ADMIN";
    public static final String PERM_UPDATE_STATUS = "perm:vulnerability:update_status";
    public static final String PERM_DELETE = "perm:vulnerability:delete";

    private final FindingRegistryProperties properties;

    /** 处置类写接口：改状态、严重度、指派、评论、批量、采纳建议、复核、不认同 AI、提交复测。 */
    public boolean canUpdate() {
        return allowed(PERM_UPDATE_STATUS);
    }

    /** 删除未关联台账的快照行。 */
    public boolean canDelete() {
        return allowed(PERM_DELETE);
    }

    private boolean allowed(String permission) {
        if (!properties.isServerAuthorizationEnabled()) {
            return true;
        }
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null || !authentication.isAuthenticated()) {
            return false;
        }
        for (GrantedAuthority authority : authentication.getAuthorities()) {
            if (authority == null) {
                continue;
            }
            String name = authority.getAuthority();
            if (ROLE_SUPER_ADMIN.equals(name) || permission.equals(name)) {
                return true;
            }
        }
        return false;
    }
}
