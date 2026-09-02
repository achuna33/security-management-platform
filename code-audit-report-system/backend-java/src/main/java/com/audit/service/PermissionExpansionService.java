package com.audit.service;

import com.audit.dto.PermissionBundleDto;
import com.audit.dto.PermissionExpansionPreviewDto;
import com.audit.model.Permission;
import com.audit.repository.PermissionRepository;
import com.audit.util.PermissionBundles;
import com.audit.util.PermissionExpansion;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

@Service
public class PermissionExpansionService {

    private final PermissionRepository permissionRepository;

    public PermissionExpansionService(PermissionRepository permissionRepository) {
        this.permissionRepository = permissionRepository;
    }

    public List<PermissionBundleDto> listBundles() {
        return PermissionBundles.definitions().stream()
                .map(definition -> {
                    PermissionBundleDto dto = new PermissionBundleDto();
                    dto.setId(definition.getId());
                    dto.setName(definition.getName());
                    dto.setDescription(definition.getDescription());
                    dto.setModule(definition.getModule());
                    dto.setPermissionCodes(new ArrayList<>(definition.getPermissionCodes()));
                    return dto;
                })
                .collect(Collectors.toList());
    }

    public Set<String> expandPermissionCodes(Collection<String> codes) {
        return PermissionExpansion.expand(codes);
    }

    public Set<String> expandPermissionCodesFromPermissions(Collection<Permission> permissions) {
        Set<String> codes = permissions.stream()
                .map(Permission::getCode)
                .filter(PermissionExpansionService::hasText)
                .collect(Collectors.toSet());
        return expandPermissionCodes(codes);
    }

    public List<Long> expandPermissionIds(Collection<Long> permissionIds) {
        if (permissionIds == null || permissionIds.isEmpty()) {
            return new ArrayList<>();
        }
        Set<Long> uniqueIds = permissionIds.stream()
                .filter(java.util.Objects::nonNull)
                .collect(Collectors.toCollection(HashSet::new));
        List<Permission> selected = permissionRepository.findAllById(uniqueIds);
        Set<String> expandedCodes = expandPermissionCodesFromPermissions(selected);
        return permissionRepository.findByCodeIn(expandedCodes).stream()
                .map(Permission::getId)
                .sorted()
                .collect(Collectors.toList());
    }

    public PermissionExpansionPreviewDto previewExpansion(Collection<Long> permissionIds) {
        Set<Long> uniqueIds = permissionIds == null
                ? new HashSet<>()
                : permissionIds.stream()
                        .filter(java.util.Objects::nonNull)
                        .collect(Collectors.toCollection(HashSet::new));
        List<Permission> selected = uniqueIds.isEmpty()
                ? Collections.<Permission>emptyList()
                : permissionRepository.findAllById(uniqueIds);
        List<String> requestedCodes = selected.stream()
                .map(Permission::getCode)
                .filter(PermissionExpansionService::hasText)
                .sorted()
                .collect(Collectors.toList());
        Set<String> expandedCodes = expandPermissionCodesFromPermissions(selected);
        List<String> expandedSorted = expandedCodes.stream().sorted().collect(Collectors.toList());
        List<String> autoAdded = PermissionExpansion.autoAddedCodes(requestedCodes, expandedSorted).stream()
                .sorted()
                .collect(Collectors.toList());

        PermissionExpansionPreviewDto dto = new PermissionExpansionPreviewDto();
        dto.setRequestedCodes(requestedCodes);
        dto.setExpandedCodes(expandedSorted);
        dto.setAutoAddedCodes(autoAdded);
        return dto;
    }

    private static boolean hasText(String value) {
        return value != null && !value.trim().isEmpty();
    }
}
