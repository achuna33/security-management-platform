package com.audit.service;

import com.audit.model.Requirement;
import com.audit.model.System;
import com.audit.model.User;
import com.audit.model.Vulnerability;
import com.audit.model.UserBusinessLineOverride;
import com.audit.repository.SystemRepository;
import com.audit.repository.UserBusinessLineOverrideRepository;
import com.audit.util.RoleCapability;
import com.audit.util.VulnerabilityAuthorization;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;

import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

@Service
public class BusinessLineAccessService {

    @Autowired
    private UserBusinessLineOverrideRepository userBusinessLineOverrideRepository;

    @Autowired
    private SystemRepository systemRepository;

    @Autowired
    @org.springframework.context.annotation.Lazy
    private BusinessLineService businessLineService;

    @Autowired(required = false)
    private DataScopeService dataScopeService;

    public boolean hasAllAccess(User user) {
        return user != null
                && (RoleCapability.isAdminOrAuditor(RoleCapabilityCache.capabilityOf(user.getRole()))
                || (dataScopeService != null && dataScopeService.hasAllScope(user)));
    }

    public Set<String> getEffectiveBusinessLines(User user) {
        if (user == null) {
            return Collections.emptySet();
        }
        if (hasAllAccess(user)) {
            return new HashSet<>(systemRepository.findDistinctBusinessLines());
        }

        return userBusinessLineOverrideRepository.findByUserId(user.getId()).stream()
                .filter(override -> override.getOverrideType() == null
                        || UserBusinessLineOverride.GRANT.equalsIgnoreCase(override.getOverrideType()))
                .map(UserBusinessLineOverride::getBusinessLine)
                .collect(Collectors.collectingAndThen(Collectors.toSet(), lines -> {
                    if (dataScopeService != null) {
                        lines.addAll(dataScopeService.getAllowedBusinessLines(user));
                    }
                    return lines;
                }));
    }

    public List<String> getEffectiveBusinessLinesList(User user) {
        return getEffectiveBusinessLines(user).stream().sorted().collect(Collectors.toList());
    }

    public List<System> getAccessibleSystems(User user) {
        if (hasAllAccess(user)) {
            return systemRepository.findAll();
        }
        Set<String> lines = getEffectiveBusinessLines(user);
        if (lines.isEmpty()) {
            return Collections.emptyList();
        }
        return systemRepository.findByBusinessLineIn(lines);
    }

    public Set<String> getAccessibleSystemNames(User user) {
        return getAccessibleSystems(user).stream()
                .map(System::getSystemName)
                .collect(Collectors.toSet());
    }

    public boolean canAccessSystemName(User user, String systemName) {
        if (hasAllAccess(user)) {
            return true;
        }
        return user != null
                && user.getId() != null
                && systemName != null
                && getAccessibleSystemNames(user).contains(systemName);
    }

    public void assertSystemAccessible(User user, Long systemId) {
        if (hasAllAccess(user)) {
            return;
        }
        Set<String> lines = getEffectiveBusinessLines(user);
        if (lines.isEmpty() || !systemRepository.findByIdAndBusinessLineIn(systemId, lines).isPresent()) {
            throw new AccessDeniedException("No access to system id: " + systemId);
        }
    }

    public void assertBusinessLineAccessible(User user, String businessLine) {
        if (hasAllAccess(user)) {
            return;
        }
        if (businessLine == null || businessLine.trim().isEmpty()) {
            throw new AccessDeniedException("Business line is required");
        }
        if (!getEffectiveBusinessLines(user).contains(businessLine)) {
            throw new AccessDeniedException("No access to business line: " + businessLine);
        }
    }

    public void assertSystemNameAccessible(User user, String systemName) {
        if (!canAccessSystemName(user, systemName)) {
            throw new AccessDeniedException("No access to system: " + systemName);
        }
    }

    /** All distinct business lines registered on technical systems (full table). */
    public List<String> getDistinctBusinessLines() {
        if (businessLineService != null) {
            List<String> fromTable = businessLineService.getEnabledBusinessLineNames();
            if (!fromTable.isEmpty()) {
                return fromTable;
            }
        }
        return systemRepository.findDistinctBusinessLines();
    }

    /** Distinct business lines from technical systems visible to the current user. */
    public List<String> getDistinctBusinessLinesForUser(User user) {
        if (user == null) {
            return Collections.emptyList();
        }
        if (hasAllAccess(user)) {
            return getDistinctBusinessLines();
        }
        Set<String> allowed = getEffectiveBusinessLines(user);
        return getDistinctBusinessLines().stream()
                .filter(allowed::contains)
                .collect(Collectors.toList());
    }

    public VulnerabilityAccessScope getVulnerabilityAccessScope(User user) {
        if (user == null) {
            return VulnerabilityAccessScope.restricted(Collections.emptySet());
        }
        // 管理员与安全角色默认可查看全部漏洞
        if (hasAllAccess(user) || VulnerabilityAuthorization.canViewByDefaultRole(user)) {
            return VulnerabilityAccessScope.all();
        }
        // 其他角色：仪表盘仍按业务线粗过滤；明细查看走 vulnerability_viewers
        return VulnerabilityAccessScope.restricted(getAccessibleSystemNames(user));
    }

    public static final class VulnerabilityAccessScope {
        private final boolean allAccess;
        private final Set<String> systemNames;

        private VulnerabilityAccessScope(boolean allAccess, Set<String> systemNames) {
            this.allAccess = allAccess;
            this.systemNames = systemNames == null ? Collections.emptySet() : systemNames;
        }

        public static VulnerabilityAccessScope all() {
            return new VulnerabilityAccessScope(true, Collections.emptySet());
        }

        public static VulnerabilityAccessScope restricted(Set<String> systemNames) {
            return new VulnerabilityAccessScope(false, systemNames);
        }

        public boolean isAllAccess() {
            return allAccess;
        }

        public Set<String> getSystemNames() {
            return systemNames;
        }

        public boolean isEmpty() {
            return !allAccess && systemNames.isEmpty();
        }
    }

    public List<Vulnerability> filterVulnerabilities(User user, List<Vulnerability> vulnerabilities) {
        if (user == null || hasAllAccess(user)) {
            return vulnerabilities;
        }
        Set<String> names = getAccessibleSystemNames(user);
        return vulnerabilities.stream()
                .filter(v -> v.getSystemName() != null && names.contains(v.getSystemName()))
                .collect(Collectors.toList());
    }

    public List<Requirement> filterRequirements(User user, List<Requirement> requirements) {
        if (user == null || hasAllAccess(user)) {
            return requirements;
        }
        Set<String> lines = getEffectiveBusinessLines(user);
        return requirements.stream()
                .filter(r -> r.getSystem() != null && lines.contains(r.getSystem().getBusinessLine()))
                .collect(Collectors.toList());
    }

    public void assertRequirementAccessible(User user, Requirement requirement) {
        if (requirement == null) {
            throw new AccessDeniedException("Requirement not found");
        }
        if (hasAllAccess(user)) {
            return;
        }
        if (requirement.getSystem() == null) {
            throw new AccessDeniedException("Requirement has no associated system");
        }
        assertBusinessLineAccessible(user, requirement.getSystem().getBusinessLine());
    }
}
