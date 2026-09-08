package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.model.ProjectConfig;

public interface ProjectConfigService {
    ProjectConfigDTO getProjectConfigByProjectId(Long projectId);
    ProjectConfigDTO createOrUpdateProjectConfig(ProjectConfigDTO projectConfigDTO);
    void deleteProjectConfigByProjectId(Long projectId);
    ProjectConfig getProjectConfigEntityByProjectId(Long projectId);
}