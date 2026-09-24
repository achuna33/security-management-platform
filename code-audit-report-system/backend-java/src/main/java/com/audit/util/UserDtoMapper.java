package com.audit.util;

import com.audit.dto.PermissionDto;
import com.audit.dto.UserDto;
import com.audit.model.Permission;
import com.audit.model.User;
import com.audit.service.BusinessLineAccessService;
import com.audit.service.PermissionService;
import com.audit.service.RoleCapabilityCache;
import com.audit.service.VulnerabilityVisibilityPolicyService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.text.SimpleDateFormat;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

@Component
public class UserDtoMapper {

    @Autowired
    private PermissionService permissionService;

    @Autowired
    private BusinessLineAccessService businessLineAccessService;

    @Autowired
    private VulnerabilityVisibilityPolicyService vulnerabilityVisibilityPolicyService;

    public UserDto toDto(User user) {
        UserDto userDto = new UserDto();
        userDto.setId(user.getId());
        userDto.setUsername(user.getUsername());
        userDto.setEmployeeNo(user.getEmployeeNo());
        userDto.setEmail(user.getEmail());
        userDto.setRole(user.getRole());
        userDto.setCapability(RoleCapabilityCache.capabilityOf(user.getRole()));
        userDto.setStatus(user.getStatus() != null ? user.getStatus().name() : User.UserStatus.active.name());
        userDto.setForcePasswordChange(Boolean.TRUE.equals(user.getForcePasswordChange()));

        SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss");
        if (user.getCreatedAt() != null) {
            userDto.setCreatedAt(sdf.format(user.getCreatedAt()));
        }
        if (user.getUpdatedAt() != null) {
            userDto.setUpdatedAt(sdf.format(user.getUpdatedAt()));
        }

        List<Permission> userPermissions = permissionService.getPermissionsByUserId(user.getId());
        List<PermissionDto> permissionDtos = userPermissions.stream()
                .map(permission -> {
                    PermissionDto dto = new PermissionDto();
                    dto.setId(permission.getId());
                    dto.setName(permission.getName());
                    dto.setCode(permission.getCode());
                    dto.setPath(permission.getPath());
                    dto.setParentCode(permission.getParentCode());
                    dto.setOrderNum(permission.getOrderNum());
                    dto.setIcon(permission.getIcon());
                    dto.setHasPermission(true);
                    return dto;
                })
                .collect(Collectors.toList());
        appendVisibilityUiPermissions(user, permissionDtos);
        userDto.setPermissions(permissionDtos);

        userDto.setAllBusinessLineAccess(businessLineAccessService.hasAllAccess(user));
        userDto.setAllowedBusinessLines(businessLineAccessService.getEffectiveBusinessLinesList(user));

        return userDto;
    }

    private void appendVisibilityUiPermissions(User user, List<PermissionDto> permissions) {
        List<com.audit.dto.VulnerabilityVisibilityEffectiveTabDto> tabs =
                vulnerabilityVisibilityPolicyService.resolveEffectiveTabs(user);
        if (tabs.isEmpty()) {
            return;
        }
        Set<String> codes = permissions.stream()
                .map(PermissionDto::getCode)
                .filter(code -> code != null)
                .map(String::toLowerCase)
                .collect(Collectors.toCollection(HashSet::new));
        addVirtualPermission(permissions, codes, "vulnerabilities", "漏洞管理");
        for (com.audit.dto.VulnerabilityVisibilityEffectiveTabDto tab : tabs) {
            if ("*".equals(tab.getDiscoveryType())) {
                addVirtualPermission(permissions, codes,
                        VulnerabilityDiscoveryTypeAccess.VIEW_ALL, "查看全部来源");
                continue;
            }
            for (VulnerabilityDiscoveryTypeAccess.DiscoveryTypeView entry
                    : VulnerabilityDiscoveryTypeAccess.entries()) {
                if (entry.getDiscoveryType().equals(tab.getDiscoveryType())) {
                    addVirtualPermission(permissions, codes,
                            entry.getPermissionCode(), entry.getLabel());
                    break;
                }
            }
        }
    }

    private void addVirtualPermission(
            List<PermissionDto> permissions, Set<String> codes, String code, String name) {
        if (!codes.add(code.toLowerCase())) {
            return;
        }
        PermissionDto dto = new PermissionDto();
        dto.setName(name);
        dto.setCode(code);
        dto.setHasPermission(true);
        permissions.add(dto);
    }
}
