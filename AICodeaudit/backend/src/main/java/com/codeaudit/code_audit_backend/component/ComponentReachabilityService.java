package com.codeaudit.code_audit_backend.component;

import com.codeaudit.code_audit_backend.model.ComponentVulnerability;
import com.codeaudit.code_audit_backend.model.ProjectComponent;
import com.codeaudit.code_audit_backend.neo4j.repository.MethodRepository;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import com.codeaudit.code_audit_backend.repository.ProjectComponentRepository;
import com.codeaudit.code_audit_backend.config.ScaRuntimeConfig;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

@Service
@RequiredArgsConstructor
@Slf4j
public class ComponentReachabilityService {

    private final MethodRepository methodRepository;
    private final ProjectComponentRepository projectComponentRepository;
    private final ComponentVulnerabilityRepository componentVulnerabilityRepository;
    private final ScaRuntimeConfig scaRuntimeConfig;

    public boolean isEnabled() {
        return scaRuntimeConfig.isReachabilityEnabled();
    }

    @Transactional
    public int annotateTask(Long projectId, Long auditTaskId) {
        if (!scaRuntimeConfig.isReachabilityEnabled() || projectId == null || auditTaskId == null) {
            return 0;
        }
        List<ProjectComponent> components = projectComponentRepository.findByAuditTaskId(auditTaskId);
        if (components == null || components.isEmpty()) {
            return 0;
        }
        Map<Long, Boolean> reachableByComponent = new HashMap<Long, Boolean>();
        for (ProjectComponent component : components) {
            Boolean reachable = resolveReachability(projectId, component);
            reachableByComponent.put(component.getId(), reachable);
        }

        List<ComponentVulnerability> vulns = componentVulnerabilityRepository.findByAuditTaskId(auditTaskId);
        int updated = 0;
        for (ComponentVulnerability vuln : vulns) {
            if (vuln.getComponent() == null || vuln.getComponent().getId() == null) {
                continue;
            }
            Boolean reachable = reachableByComponent.get(vuln.getComponent().getId());
            vuln.setReachable(reachable);
            componentVulnerabilityRepository.save(vuln);
            updated++;
        }
        log.info("Component reachability annotated taskId={} vulns={}", auditTaskId, updated);
        return updated;
    }

    Boolean resolveReachability(Long projectId, ProjectComponent component) {
        if (component == null || !StringUtils.hasText(component.getPackageName())) {
            return null;
        }
        String prefix = packagePrefix(component.getEcosystem(), component.getPackageName());
        if (!StringUtils.hasText(prefix)) {
            return null;
        }
        try {
            Long count = methodRepository.countReachableLibraryCalls(projectId, prefix);
            return count != null && count > 0;
        } catch (Exception ex) {
            log.warn("Reachability query failed projectId={} package={}: {}",
                    projectId, component.getPackageName(), ex.getMessage());
            return null;
        }
    }

    static String packagePrefix(String ecosystem, String packageName) {
        if (!StringUtils.hasText(packageName)) {
            return null;
        }
        String eco = ecosystem != null ? ecosystem.trim().toLowerCase(Locale.ROOT) : "";
        if ("maven".equals(eco) || packageName.contains(":")) {
            int idx = packageName.indexOf(':');
            if (idx > 0) {
                return packageName.substring(0, idx).trim();
            }
        }
        return null;
    }
}
