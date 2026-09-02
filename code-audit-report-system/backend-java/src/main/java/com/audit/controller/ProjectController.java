package com.audit.controller;

import com.audit.dto.ProjectDTO;
import com.audit.dto.ProjectResponseDTO;
import com.audit.dto.ProjectVulnerabilitySummaryDto;
import com.audit.dto.UserDto;
import com.audit.exception.ResourceNotFoundException;
import com.audit.model.Project;
import com.audit.model.User;
import com.audit.service.ProjectService;
import com.audit.service.BusinessLineAccessService;
import com.audit.util.ActionPermissions;
import com.audit.util.SecurityUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

@RestController
@RequestMapping("/api/projects")
public class ProjectController {

    private static final Logger logger = LoggerFactory.getLogger(ProjectController.class);
    private final ProjectService projectService;
    private final BusinessLineAccessService businessLineAccessService;

    public ProjectController(
            ProjectService projectService,
            BusinessLineAccessService businessLineAccessService) {
        this.projectService = projectService;
        this.businessLineAccessService = businessLineAccessService;
    }
    
    // 将Project对象转换为ProjectResponseDTO对象
    private ProjectResponseDTO convertToProjectResponseDTO(Project project) {
        ProjectResponseDTO dto = new ProjectResponseDTO();
        dto.setId(project.getId());
        dto.setName(project.getName());
        dto.setDescription(project.getDescription());
        dto.setStatus(project.getStatus());
        dto.setCreatedAt(project.getCreatedAt());
        dto.setUpdatedAt(project.getUpdatedAt());
        
        dto.setOwnerName(resolveOwnerName(project));

        // 保留旧 owner 对象，兼容仍使用账号负责人的历史接口调用方。
        if (project.getOwner() != null) {
            User owner = project.getOwner();
            UserDto ownerDto = new UserDto();
            ownerDto.setId(owner.getId());
            ownerDto.setUsername(owner.getUsername());
            ownerDto.setEmail(owner.getEmail());
            ownerDto.setRole(owner.getRole());
            
            dto.setOwner(ownerDto);
        }

        if (project.getSystem() != null) {
            dto.setSystemId(project.getSystem().getId());
            dto.setSystemName(project.getSystem().getSystemName());
            dto.setSystemAbbreviation(project.getSystem().getSystemAbbreviation());
        }
        
        return dto;
    }
    
    // 获取所有项目
    @GetMapping
    public ResponseEntity<List<ProjectResponseDTO>> getAllProjects() {
        logger.info("Fetching all projects");
        User user = SecurityUtils.getCurrentUser();
        List<Project> projects = projectService.getAllProjects(user);
        List<ProjectResponseDTO> projectResponseDTOs = new ArrayList<>();
        
        for (Project project : projects) {
            projectResponseDTOs.add(convertToProjectResponseDTO(project));
        }
        
        logger.info("Fetched {} projects", projects.size());
        return new ResponseEntity<>(projectResponseDTOs, HttpStatus.OK);
    }
    
    // 获取单个项目
    @GetMapping("/{id}")
    public ResponseEntity<ProjectResponseDTO> getProjectById(@PathVariable String id) {
        logger.info("Fetching project by ID: {}", id);
        try {
            Long projectId = Long.parseLong(id);
            User user = SecurityUtils.getCurrentUser();
            Optional<Project> projectOptional = projectService.getAccessibleProjectById(projectId, user);
            if (projectOptional.isPresent()) {
                Project project = projectOptional.get();
                logger.info("Project found: {} (ID: {})", project.getName(), project.getId());
                return new ResponseEntity<>(convertToProjectResponseDTO(project), HttpStatus.OK);
            } else {
                logger.error("Project not found with ID: {}", id);
                return new ResponseEntity<>(HttpStatus.NOT_FOUND);
            }
        } catch (NumberFormatException e) {
            logger.error("Invalid project ID format: {}", id);
            return new ResponseEntity<>(HttpStatus.BAD_REQUEST);
        }
    }
    
    // 创建项目
    @PostMapping
    @PreAuthorize(ActionPermissions.CAN_CREATE_PROJECTS)
    public ResponseEntity<ProjectResponseDTO> createProject(@RequestBody ProjectDTO projectDTO) {
        logger.info("Creating project: {}", projectDTO.getName());
        try {
            Project project = new Project();
            project.setName(projectDTO.getName());
            project.setDescription(projectDTO.getDescription());
            project.setStatus(projectDTO.getStatus());
            User currentUser = SecurityUtils.getCurrentUser();
            bindAccessibleSystem(project, projectDTO.getSystemId(), currentUser);
            
            project.setOwnerName(requireOwnerName(projectDTO));
            
            // 创建项目
            Project savedProject = projectService.createProject(project);
            logger.info("Project created successfully: {} (ID: {})", savedProject.getName(), savedProject.getId());
            return new ResponseEntity<>(convertToProjectResponseDTO(savedProject), HttpStatus.CREATED);
        } catch (org.springframework.security.access.AccessDeniedException e) {
            throw e;
        } catch (IllegalArgumentException e) {
            logger.warn("Failed to create project: {}", e.getMessage());
            throw e;
        }
    }
    
    // 更新项目
    @PutMapping("/{id}")
    @PreAuthorize(ActionPermissions.CAN_EDIT_PROJECTS)
    public ResponseEntity<ProjectResponseDTO> updateProject(@PathVariable String id, @RequestBody ProjectDTO projectDTO) {
        logger.info("Updating project with ID: {}", id);
        try {
            Long projectId = Long.parseLong(id);
            
            // 获取现有项目
            Project existingProject = projectService.getProjectById(projectId)
                    .orElseThrow(() -> new ResourceNotFoundException("项目不存在或已被删除"));
            
            // 更新基本信息
            existingProject.setName(projectDTO.getName());
            existingProject.setDescription(projectDTO.getDescription());
            existingProject.setStatus(projectDTO.getStatus());
            User currentUser = SecurityUtils.getCurrentUser();
            assertProjectAccessible(existingProject, currentUser);
            bindAccessibleSystem(existingProject, projectDTO.getSystemId(), currentUser);
            
            existingProject.setOwnerName(requireOwnerName(projectDTO));
            existingProject.setOwner(null);
            
            Project updatedProject = projectService.updateProject(projectId, existingProject);
            logger.info("Project updated successfully: {} (ID: {})", updatedProject.getName(), updatedProject.getId());
            return new ResponseEntity<>(convertToProjectResponseDTO(updatedProject), HttpStatus.OK);
        } catch (NumberFormatException e) {
            logger.error("Invalid project ID format: {}", id);
            return new ResponseEntity<>(HttpStatus.BAD_REQUEST);
        } catch (org.springframework.security.access.AccessDeniedException e) {
            throw e;
        } catch (IllegalArgumentException e) {
            logger.warn("Failed to update project: {}", e.getMessage());
            throw e;
        }
    }
    
    // 删除项目
    @DeleteMapping("/{id}")
    @PreAuthorize(ActionPermissions.CAN_DELETE_PROJECTS)
    public ResponseEntity<Void> deleteProject(@PathVariable String id) {
        logger.info("Deleting project with ID: {}", id);
        try {
            Long projectId = Long.parseLong(id);
            User user = SecurityUtils.getCurrentUser();
            projectService.deleteProject(projectId, user);
            logger.info("Project deleted successfully with ID: {}", id);
            return new ResponseEntity<>(HttpStatus.NO_CONTENT);
        } catch (NumberFormatException e) {
            logger.error("Invalid project ID format: {}", id);
            return new ResponseEntity<>(HttpStatus.BAD_REQUEST);
        } catch (org.springframework.security.access.AccessDeniedException e) {
            throw e;
        } catch (RuntimeException e) {
            logger.error("Failed to delete project: {}", e.getMessage());
            return new ResponseEntity<>(HttpStatus.NOT_FOUND);
        }
    }

    @GetMapping("/{id}/vulnerability-summary")
    public ResponseEntity<ProjectVulnerabilitySummaryDto> getProjectVulnerabilitySummary(@PathVariable String id) {
        try {
            Long projectId = Long.parseLong(id);
            User user = SecurityUtils.getCurrentUser();
            return ResponseEntity.ok(projectService.getVulnerabilitySummary(projectId, user));
        } catch (NumberFormatException e) {
            return new ResponseEntity<>(HttpStatus.BAD_REQUEST);
        } catch (org.springframework.security.access.AccessDeniedException e) {
            throw e;
        } catch (RuntimeException e) {
            return new ResponseEntity<>(HttpStatus.NOT_FOUND);
        }
    }

    private void bindAccessibleSystem(Project project, Long systemId, User user) {
        if (systemId == null) {
            throw new IllegalArgumentException("项目必须绑定子系统");
        }
        businessLineAccessService.assertSystemAccessible(user, systemId);
        com.audit.model.System system = new com.audit.model.System();
        system.setId(systemId);
        project.setSystem(system);
    }

    private void assertProjectAccessible(Project project, User user) {
        if (project == null || project.getSystem() == null || project.getSystem().getId() == null) {
            throw new org.springframework.security.access.AccessDeniedException("项目未绑定可访问的系统");
        }
        businessLineAccessService.assertSystemAccessible(user, project.getSystem().getId());
    }

    private String requireOwnerName(ProjectDTO projectDTO) {
        String ownerName = projectDTO.getOwner() == null ? "" : projectDTO.getOwner().trim();
        if (ownerName.isEmpty()) {
            throw new IllegalArgumentException("请输入项目负责人");
        }
        return ownerName;
    }

    private String resolveOwnerName(Project project) {
        if (project.getOwnerName() != null && !project.getOwnerName().trim().isEmpty()) {
            return project.getOwnerName().trim();
        }
        if (project.getOwner() != null && project.getOwner().getUsername() != null) {
            return project.getOwner().getUsername();
        }
        if (project.getSystem() != null && project.getSystem().getSystemOwner() != null) {
            return project.getSystem().getSystemOwner();
        }
        return null;
    }
}
