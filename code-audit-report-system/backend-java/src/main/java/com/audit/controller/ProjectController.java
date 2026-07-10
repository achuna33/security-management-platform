package com.audit.controller;

import com.audit.dto.ProjectDTO;
import com.audit.dto.ProjectResponseDTO;
import com.audit.dto.ProjectVulnerabilitySummaryDto;
import com.audit.dto.UserDto;
import com.audit.model.Project;
import com.audit.model.User;
import com.audit.service.ProjectService;
import com.audit.service.UserService;
import com.audit.util.SecurityUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api/projects")
public class ProjectController {

    private static final Logger logger = LoggerFactory.getLogger(ProjectController.class);
    private final ProjectService projectService;
    private final UserService userService;

    public ProjectController(ProjectService projectService, UserService userService) {
        this.projectService = projectService;
        this.userService = userService;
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
        
        // 转换owner字段，避免返回密码
        if (project.getOwner() != null) {
            User owner = project.getOwner();
            UserDto ownerDto = new UserDto();
            ownerDto.setId(owner.getId());
            ownerDto.setUsername(owner.getUsername());
            ownerDto.setEmail(owner.getEmail());
            ownerDto.setRole(owner.getRole());
            
            SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss");
            if (owner.getCreatedAt() != null) {
                ownerDto.setCreatedAt(sdf.format(owner.getCreatedAt()));
            }
            if (owner.getUpdatedAt() != null) {
                ownerDto.setUpdatedAt(sdf.format(owner.getUpdatedAt()));
            }
            
            dto.setOwner(ownerDto);
        }
        
        return dto;
    }
    
    // 获取所有项目
    @GetMapping
    public ResponseEntity<List<ProjectResponseDTO>> getAllProjects() {
        logger.info("Fetching all projects");
        List<Project> projects = projectService.getAllProjects();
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
            Optional<Project> projectOptional = projectService.getProjectById(projectId);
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
    public ResponseEntity<ProjectResponseDTO> createProject(@RequestBody ProjectDTO projectDTO) {
        logger.info("Creating project: {}", projectDTO.getName());
        try {
            Project project = new Project();
            project.setName(projectDTO.getName());
            project.setDescription(projectDTO.getDescription());
            project.setStatus(projectDTO.getStatus());
            
            // 设置项目负责人
            User owner = userService.findByUsername(projectDTO.getOwner())
                    .orElseThrow(() -> new RuntimeException("User not found with username: " + projectDTO.getOwner()));
            project.setOwner(owner);
            
            // 创建项目
            Project savedProject = projectService.createProject(project);
            logger.info("Project created successfully: {} (ID: {})", savedProject.getName(), savedProject.getId());
            return new ResponseEntity<>(convertToProjectResponseDTO(savedProject), HttpStatus.CREATED);
        } catch (RuntimeException e) {
            logger.error("Failed to create project: {}", e.getMessage());
            return new ResponseEntity<>(HttpStatus.BAD_REQUEST);
        }
    }
    
    // 更新项目
    @PutMapping("/{id}")
    public ResponseEntity<ProjectResponseDTO> updateProject(@PathVariable String id, @RequestBody ProjectDTO projectDTO) {
        logger.info("Updating project with ID: {}", id);
        try {
            Long projectId = Long.parseLong(id);
            
            // 获取现有项目
            Project existingProject = projectService.getProjectById(projectId)
                    .orElseThrow(() -> new RuntimeException("Project not found with ID: " + id));
            
            // 更新基本信息
            existingProject.setName(projectDTO.getName());
            existingProject.setDescription(projectDTO.getDescription());
            existingProject.setStatus(projectDTO.getStatus());
            
            // 更新项目负责人
            User owner = userService.findByUsername(projectDTO.getOwner())
                    .orElseThrow(() -> new RuntimeException("User not found with username: " + projectDTO.getOwner()));
            existingProject.setOwner(owner);
            
            Project updatedProject = projectService.updateProject(projectId, existingProject);
            logger.info("Project updated successfully: {} (ID: {})", updatedProject.getName(), updatedProject.getId());
            return new ResponseEntity<>(convertToProjectResponseDTO(updatedProject), HttpStatus.OK);
        } catch (NumberFormatException e) {
            logger.error("Invalid project ID format: {}", id);
            return new ResponseEntity<>(HttpStatus.BAD_REQUEST);
        } catch (RuntimeException e) {
            logger.error("Failed to update project: {}", e.getMessage());
            return new ResponseEntity<>(HttpStatus.NOT_FOUND);
        }
    }
    
    // 删除项目
    @DeleteMapping("/{id}")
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
        } catch (RuntimeException e) {
            logger.error("Failed to delete project: {}", e.getMessage());
            return new ResponseEntity<>(HttpStatus.NOT_FOUND);
        }
    }

    @GetMapping("/{id}/vulnerability-summary")
    public ResponseEntity<ProjectVulnerabilitySummaryDto> getProjectVulnerabilitySummary(@PathVariable String id) {
        try {
            Long projectId = Long.parseLong(id);
            return ResponseEntity.ok(projectService.getVulnerabilitySummary(projectId));
        } catch (NumberFormatException e) {
            return new ResponseEntity<>(HttpStatus.BAD_REQUEST);
        } catch (RuntimeException e) {
            return new ResponseEntity<>(HttpStatus.NOT_FOUND);
        }
    }
}