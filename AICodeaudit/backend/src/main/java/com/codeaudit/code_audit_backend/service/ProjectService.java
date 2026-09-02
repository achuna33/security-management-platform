package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.dto.ProjectDTO;
import com.codeaudit.code_audit_backend.model.Project;
import java.util.List;

public interface ProjectService {
    List<ProjectDTO> getAllProjects();
    List<ProjectDTO> getProjectsBySystemId(Long systemId);
    ProjectDTO getProjectById(Long id);
    ProjectDTO createProject(ProjectDTO projectDTO);
    ProjectDTO updateProject(Long id, ProjectDTO projectDTO);
    void deleteProject(Long id);
    void deleteAllProjects();
    Project getProjectEntityById(Long id);
    void updateProjectConfigCompleted(Long projectId, boolean configCompleted);

    void updateProjectAuditCompleted(Long projectId, boolean auditCompleted);
}