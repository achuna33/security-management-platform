package com.audit.service;

import com.audit.model.Role;
import com.audit.repository.RoleRepository;
import com.audit.util.RoleCapability;
import com.audit.util.RoleConstants;
import com.audit.util.RoleDefaults;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import javax.annotation.PostConstruct;
import java.util.Collections;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * In-memory map of roleCode → capability. Refreshed on startup and after role CRUD.
 */
@Component
public class RoleCapabilityCache {

    private static final Logger logger = LoggerFactory.getLogger(RoleCapabilityCache.class);

    private static volatile RoleCapabilityCache INSTANCE;

    private final RoleRepository roleRepository;
    private final Map<String, String> capabilityByRole = new ConcurrentHashMap<>();

    public RoleCapabilityCache(RoleRepository roleRepository) {
        this.roleRepository = roleRepository;
    }

    @PostConstruct
    public void init() {
        INSTANCE = this;
        refresh();
    }

    public void refresh() {
        Map<String, String> next = new ConcurrentHashMap<>();
        for (Role role : roleRepository.findAll()) {
            if (role.getCode() != null && role.getCapability() != null) {
                next.put(role.getCode().toLowerCase(), role.getCapability().toLowerCase());
            }
        }
        // Fallback for environments before seed runs
        for (String builtin : RoleDefaults.listRoleCodes()) {
            next.putIfAbsent(builtin.toLowerCase(), RoleCapability.forBuiltinRole(builtin));
        }
        capabilityByRole.clear();
        capabilityByRole.putAll(next);
        logger.debug("Role capability cache refreshed, size={}", capabilityByRole.size());
    }

    public String getCapability(String roleCode) {
        if (roleCode == null || roleCode.trim().isEmpty()) {
            return RoleCapability.USER;
        }
        String key = roleCode.trim().toLowerCase();
        String capability = capabilityByRole.get(key);
        if (capability != null) {
            return capability;
        }
        if (RoleConstants.SUPER_ADMIN.equalsIgnoreCase(key)) {
            return RoleCapability.ADMIN;
        }
        return RoleCapability.USER;
    }

    public Map<String, String> snapshot() {
        return Collections.unmodifiableMap(capabilityByRole);
    }

    public static String capabilityOf(String roleCode) {
        RoleCapabilityCache cache = INSTANCE;
        if (cache == null) {
            return RoleCapability.forBuiltinRole(roleCode);
        }
        return cache.getCapability(roleCode);
    }
}
