package com.audit.util;

import com.audit.dto.PermissionDto;
import com.audit.dto.UserDto;
import com.audit.model.Permission;
import com.audit.model.User;
import com.audit.service.BusinessLineAccessService;
import com.audit.service.PermissionService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.text.SimpleDateFormat;
import java.util.List;
import java.util.stream.Collectors;

@Component
public class UserDtoMapper {

    @Autowired
    private PermissionService permissionService;

    @Autowired
    private BusinessLineAccessService businessLineAccessService;

    public UserDto toDto(User user) {
        UserDto userDto = new UserDto();
        userDto.setId(user.getId());
        userDto.setUsername(user.getUsername());
        userDto.setEmail(user.getEmail());
        userDto.setRole(user.getRole());
        userDto.setStatus(user.getStatus() != null ? user.getStatus().name() : User.UserStatus.active.name());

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
        userDto.setPermissions(permissionDtos);

        userDto.setAllBusinessLineAccess(businessLineAccessService.hasAllAccess(user));
        userDto.setAllowedBusinessLines(businessLineAccessService.getEffectiveBusinessLinesList(user));

        return userDto;
    }
}
