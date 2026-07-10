package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.entity.BusinessLine;
import com.codeaudit.code_audit_backend.entity.System;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.repository.BusinessLineRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.repository.SystemRepository;
import com.codeaudit.code_audit_backend.service.CodeRepositoryService;
import com.codeaudit.code_audit_backend.service.ProjectService;
import com.codeaudit.code_audit_backend.service.SystemService;
import com.codeaudit.code_audit_backend.integration.vulnops.VulnOpsSystemSyncService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Service
public class SystemServiceImpl implements SystemService {

    @Autowired
    private SystemRepository systemRepository;
    @Autowired
    private BusinessLineRepository businessLineRepository;
    @Autowired
    private ProjectRepository projectRepository;
    @Autowired
    private ProjectService projectService;
    @Autowired
    private CodeRepositoryService codeRepositoryService;

    @Autowired(required = false)
    private VulnOpsSystemSyncService vulnOpsSystemSyncService;

    @Override
    public List<System> getAllSystems() {
        return systemRepository.findAll();
    }

    @Override
    public System getSystemById(Long id) {
        return systemRepository.findById(id).orElse(null);
    }

    @Override
    public System createSystem(System system) {
        resolveBusinessLine(system);
        System saved = systemRepository.save(system);
        triggerVulnOpsSync(saved.getId());
        return saved;
    }

    @Override
    public System updateSystem(Long id, System system) {
        System existingSystem = systemRepository.findById(id).orElse(null);
        if (existingSystem != null) {
            existingSystem.setSystemName(system.getSystemName());
            existingSystem.setSystemShortName(system.getSystemShortName());
            existingSystem.setSystemOwner(system.getSystemOwner());
            if (system.getBusinessLineId() != null) {
                existingSystem.setBusinessLineId(system.getBusinessLineId());
                resolveBusinessLine(existingSystem);
            }
            System saved = systemRepository.save(existingSystem);
            triggerVulnOpsSync(saved.getId());
            return saved;
        }
        return null;
    }

    private void triggerVulnOpsSync(Long sastSystemId) {
        if (vulnOpsSystemSyncService != null && sastSystemId != null) {
            vulnOpsSystemSyncService.syncIfEnabled(sastSystemId);
        }
    }

    @Override
    @Transactional
    public void deleteSystem(Long id) {
        System existingSystem = systemRepository.findById(id).orElse(null);
        if (existingSystem == null) {
            return;
        }

        List<Project> projects = projectRepository.findBySystemId(id);
        for (Project project : projects) {
            Long projectId = project.getId();
            if (projectId != null) {
                projectService.deleteProject(projectId);
            }
        }
        if (existingSystem.getSystemName() != null) {
            codeRepositoryService.purgeRepositoriesBySystemName(existingSystem.getSystemName());
        }
        systemRepository.delete(existingSystem);
    }

    private void resolveBusinessLine(System system) {
        Long businessLineId = system.getBusinessLineId();
        if (businessLineId == null) {
            throw new IllegalArgumentException("请选择归属业务线");
        }
        BusinessLine businessLine = businessLineRepository.findById(businessLineId)
                .orElseThrow(() -> new IllegalArgumentException("业务线不存在，ID: " + businessLineId));
        system.setBusinessLineEntity(businessLine);
    }
}
