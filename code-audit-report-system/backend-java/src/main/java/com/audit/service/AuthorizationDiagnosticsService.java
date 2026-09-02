package com.audit.service;

import com.audit.model.Permission;
import com.audit.model.User;
import com.audit.model.Vulnerability;
import com.audit.util.RoleConstants;
import com.audit.util.VulnerabilityAuthorization;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

@Service
public class AuthorizationDiagnosticsService {
    private final UserService userService;
    private final PermissionService permissionService;
    private final BusinessLineAccessService businessLineAccessService;
    private final DataScopeService dataScopeService;
    private final VulnerabilityService vulnerabilityService;
    private final VulnerabilityViewerService vulnerabilityViewerService;
    private final VulnerabilityVisibilityPolicyService vulnerabilityVisibilityPolicyService;

    public AuthorizationDiagnosticsService(
            UserService userService,
            PermissionService permissionService,
            BusinessLineAccessService businessLineAccessService,
            DataScopeService dataScopeService,
            VulnerabilityService vulnerabilityService,
            VulnerabilityViewerService vulnerabilityViewerService,
            VulnerabilityVisibilityPolicyService vulnerabilityVisibilityPolicyService) {
        this.userService = userService;
        this.permissionService = permissionService;
        this.businessLineAccessService = businessLineAccessService;
        this.dataScopeService = dataScopeService;
        this.vulnerabilityService = vulnerabilityService;
        this.vulnerabilityViewerService = vulnerabilityViewerService;
        this.vulnerabilityVisibilityPolicyService = vulnerabilityVisibilityPolicyService;
    }

    public Map<String, Object> diagnose(Long userId, String permissionCode, Long vulnerabilityId) {
        User user = userService.getUserById(userId)
                .orElseThrow(() -> new IllegalArgumentException("用户不存在"));
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("user", userSummary(user));
        result.put("permissions", permissionSummary(user, permissionCode));
        result.put("dataScope", dataScopeSummary(user));
        if (vulnerabilityId != null) {
            result.put("vulnerability", vulnerabilitySummary(user, vulnerabilityId));
        }
        return result;
    }

    private Map<String, Object> userSummary(User user) {
        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("id", user.getId());
        summary.put("username", user.getUsername());
        summary.put("role", user.getRole());
        summary.put("capability", RoleCapabilityCache.capabilityOf(user.getRole()));
        summary.put("superAdmin", RoleConstants.SUPER_ADMIN.equalsIgnoreCase(user.getRole()));
        return summary;
    }

    private Map<String, Object> permissionSummary(User user, String permissionCode) {
        List<String> permissionCodes = permissionService.getPermissionsByUserId(user.getId()).stream()
                .map(Permission::getCode)
                .filter(StringUtils::hasText)
                .sorted()
                .collect(Collectors.toList());
        boolean superAdmin = RoleConstants.SUPER_ADMIN.equalsIgnoreCase(user.getRole());
        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("allCodes", superAdmin ? "ALL" : permissionCodes);
        if (StringUtils.hasText(permissionCode)) {
            String normalized = permissionCode.trim();
            summary.put("requestedCode", normalized);
            summary.put("hasPermission", superAdmin || permissionCodes.stream()
                    .anyMatch(code -> normalized.equalsIgnoreCase(code)));
        }
        return summary;
    }

    private Map<String, Object> dataScopeSummary(User user) {
        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("allBusinessLineAccess", businessLineAccessService.hasAllAccess(user));
        summary.put("effectiveBusinessLines", businessLineAccessService.getEffectiveBusinessLinesList(user));
        summary.put("accessibleSystemNames", businessLineAccessService.getAccessibleSystemNames(user).stream()
                .sorted()
                .collect(Collectors.toList()));
        summary.put("explicitDataScopes", dataScopeService.describeEffectiveScopes(user));
        return summary;
    }

    private Map<String, Object> vulnerabilitySummary(User user, Long vulnerabilityId) {
        Vulnerability vulnerability = vulnerabilityService.getVulnerabilityById(vulnerabilityId)
                .orElseThrow(() -> new IllegalArgumentException("漏洞不存在"));
        List<String> reasons = new ArrayList<>();
        if (VulnerabilityAuthorization.canViewByDefaultRole(user)) {
            reasons.add("ROLE_DEFAULT_VIEW");
        }
        if (user.getId() != null && user.getId().equals(vulnerability.getAssigneeId())) {
            reasons.add("ASSIGNEE");
        }
        if (user.getId() != null && user.getId().equals(vulnerability.getDiscoveredBy())) {
            reasons.add("DISCOVERED_BY");
        }
        if (VulnerabilityAuthorization.isSystemOwnerOf(user, vulnerability)) {
            reasons.add("VULNERABILITY_SYSTEM_OWNER");
        }
        if (businessLineAccessService.canAccessSystemName(user, vulnerability.getSystemName())) {
            reasons.add("BUSINESS_LINE_SYSTEM");
        }
        if (vulnerabilityViewerService.isViewer(vulnerability.getId(), user.getId())) {
            reasons.add("VULNERABILITY_VIEWER");
        }

        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("id", vulnerability.getId());
        summary.put("name", vulnerability.getName());
        summary.put("systemName", vulnerability.getSystemName());
        summary.put("discoveryType", vulnerability.getDiscoveryType());
        summary.put("canView", vulnerabilityService.canViewVulnerability(user, vulnerability));
        VulnerabilityVisibilityPolicyService.Decision decision =
                vulnerabilityVisibilityPolicyService.decisionFor(user, vulnerability.getDiscoveryType());
        if (decision != null) {
            Map<String, Object> policy = new LinkedHashMap<>();
            policy.put("id", decision.getPolicyId());
            policy.put("effect", decision.getEffect());
            policy.put("allowScopeMode", decision.getAllowScopeMode());
            policy.put("denyMode", decision.getDenyMode());
            policy.put("priority", decision.getPriority());
            policy.put("reason", decision.getReason());
            summary.put("visibilityPolicy", policy);
            if (decision.isFullDenied()) {
                summary.put("denyReason", "VISIBILITY_POLICY_DENY_FULL");
            }
        }
        summary.put("matchedReasons", reasons);
        if (reasons.isEmpty() && !summary.containsKey("denyReason")) {
            summary.put("denyReason", "NO_ROLE_SCOPE_OBJECT_OR_WORKFLOW_MATCH");
        }
        return summary;
    }
}
