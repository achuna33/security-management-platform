package com.audit.service;

import com.audit.model.Project;
import com.audit.model.System;
import com.audit.model.User;
import com.audit.repository.ProjectRepository;
import com.audit.repository.SystemRepository;
import com.audit.repository.UserRepository;
import com.audit.repository.VulnerabilityRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Optional;

@Service
public class ProjectService {
    private static final Logger logger = LoggerFactory.getLogger(ProjectService.class);
    
    @Autowired
    private ProjectRepository projectRepository;
    
    @Autowired
    private UserRepository userRepository;

    @Autowired
    private VulnerabilityRepository vulnerabilityRepository;

    @Autowired
    private SystemRepository systemRepository;

    @Autowired
    private SystemService systemService;
    
    // 创建项目
    public Project createProject(Project project) {
        logger.info("Creating new project: {}", project.getName());
        bindLinkedSystem(project);
        Project savedProject = projectRepository.save(project);
        logger.info("Project created successfully with ID: {}", savedProject.getId());
        return savedProject;
    }
    
    // 获取所有项目
    public List<Project> getAllProjects() {
        logger.debug("Fetching all projects");
        return projectRepository.findAll();
    }
    
    // 获取单个项目
    public Optional<Project> getProjectById(Long id) {
        logger.debug("Finding project by ID: {}", id);
        return projectRepository.findById(id);
    }

    /** 按绑定的应用系统查找项目（系统与项目 1:1） */
    public Optional<Project> getProjectBySystemId(Long systemId) {
        if (systemId == null) {
            return Optional.empty();
        }
        return projectRepository.findBySystemId(systemId);
    }

    /**
     * 确保系统已绑定审计项目。
     * SAST 同步过来的系统通常只有 System 记录，创建需求评审前需要补建 Project。
     */
    @Transactional
    public Project ensureProjectForSystem(System system) {
        if (system == null || system.getId() == null) {
            throw new IllegalArgumentException("System is required");
        }
        Optional<Project> existing = projectRepository.findBySystemId(system.getId());
        if (existing.isPresent()) {
            return existing.get();
        }

        Optional<Project> byName = projectRepository.findFirstByName(system.getSystemName());
        if (byName.isPresent()) {
            Project project = byName.get();
            if (project.getSystem() == null || project.getSystem().getId() == null) {
                project.setSystem(system);
                Project saved = projectRepository.save(project);
                logger.info("Bound existing project {} (ID: {}) to system {} (ID: {})",
                        saved.getName(), saved.getId(), system.getSystemName(), system.getId());
                return saved;
            }
            // 同名项目已绑定其他系统，继续新建
        }

        Project project = new Project();
        project.setName(system.getSystemName());
        project.setDescription("Auto-created for system: " + system.getSystemName());
        project.setStatus("active");
        project.setSystem(system);
        Project saved = projectRepository.save(project);
        logger.info("Auto-created project {} (ID: {}) for system {} (ID: {})",
                saved.getName(), saved.getId(), system.getSystemName(), system.getId());
        return saved;
    }
    
    // 更新项目
    public Project updateProject(Long id, Project project) {
        logger.info("Updating project with ID: {}", id);
        // 检查项目是否存在
        Project existingProject = getProjectById(id)
                .orElseThrow(() -> {
                    logger.error("Project not found with ID: {}", id);
                    return new RuntimeException("Project not found with ID: " + id);
                });
        
        // 更新项目字段
        existingProject.setName(project.getName());
        existingProject.setDescription(project.getDescription());
        existingProject.setStatus(project.getStatus());
        existingProject.setOwner(project.getOwner());
        bindLinkedSystem(existingProject);
        
        // 保存更新后的项目
        return projectRepository.save(existingProject);
    }
    
    // 删除项目及其绑定的应用系统
    @Transactional
    public void deleteProject(Long id, User user) {
        logger.info("Deleting project with ID: {}", id);
        Project project = getProjectById(id)
                .orElseThrow(() -> {
                    logger.error("Project not found with ID: {}", id);
                    return new RuntimeException("Project not found with ID: " + id);
                });
        systemService.deleteForLinkedProject(project, user);
    }

    private void bindLinkedSystem(Project project) {
        if (project.getSystem() != null && project.getSystem().getId() != null) {
            return;
        }
        Optional<System> system = systemRepository.findBySystemName(project.getName());
        system.ifPresent(project::setSystem);
    }

    public com.audit.dto.ProjectVulnerabilitySummaryDto getVulnerabilitySummary(Long projectId) {
        if (!projectRepository.existsById(projectId)) {
            throw new RuntimeException("Project not found with ID: " + projectId);
        }
        long total = vulnerabilityRepository.countRealVulnerabilitiesByProjectId(projectId);
        long active = vulnerabilityRepository.countActiveVulnerabilitiesByProjectId(projectId);
        return new com.audit.dto.ProjectVulnerabilitySummaryDto(projectId, total, active);
    }
}
