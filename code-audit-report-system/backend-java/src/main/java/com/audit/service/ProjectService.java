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
import java.util.Set;
import java.util.stream.Collectors;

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

    @Autowired
    private BusinessLineAccessService businessLineAccessService;
    
    // 创建项目
    public Project createProject(Project project) {
        logger.info("Creating new project: {}", project.getName());
        assertSystemAvailable(project, null);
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

    public List<Project> getAllProjects(User user) {
        List<Project> projects = projectRepository.findAll();
        if (businessLineAccessService.hasAllAccess(user)) {
            return projects;
        }
        Set<Long> accessibleSystemIds = businessLineAccessService.getAccessibleSystems(user).stream()
                .map(System::getId)
                .collect(Collectors.toSet());
        return projects.stream()
                .filter(project -> project.getSystem() != null
                        && project.getSystem().getId() != null
                        && accessibleSystemIds.contains(project.getSystem().getId()))
                .collect(Collectors.toList());
    }
    
    // 获取单个项目
    public Optional<Project> getProjectById(Long id) {
        logger.debug("Finding project by ID: {}", id);
        return projectRepository.findById(id);
    }

    public Optional<Project> getAccessibleProjectById(Long id, User user) {
        Optional<Project> project = projectRepository.findById(id);
        if (!project.isPresent()) {
            return Optional.empty();
        }
        assertProjectAccessible(project.get(), user);
        return project;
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
        
        assertSystemAvailable(project, id);

        // 更新项目字段
        existingProject.setName(project.getName());
        existingProject.setDescription(project.getDescription());
        existingProject.setStatus(project.getStatus());
        existingProject.setOwner(project.getOwner());
        existingProject.setOwnerName(project.getOwnerName());
        existingProject.setSystem(project.getSystem());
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
            System system = systemRepository.findById(project.getSystem().getId())
                    .orElseThrow(() -> new IllegalArgumentException(
                            "System not found with ID: " + project.getSystem().getId()));
            project.setSystem(system);
            return;
        }
        Optional<System> system = systemRepository.findFirstBySystemNameOrderByIdAsc(project.getName());
        system.ifPresent(project::setSystem);
    }

    private void assertSystemAvailable(Project project, Long currentProjectId) {
        if (project.getSystem() == null || project.getSystem().getId() == null) {
            return;
        }
        Optional<Project> boundProject = projectRepository.findBySystemId(project.getSystem().getId());
        if (boundProject.isPresent()
                && (currentProjectId == null || !currentProjectId.equals(boundProject.get().getId()))) {
            throw new IllegalArgumentException("该子系统已创建审计项目，请勿重复创建");
        }
    }

    public com.audit.dto.ProjectVulnerabilitySummaryDto getVulnerabilitySummary(Long projectId) {
        if (!projectRepository.existsById(projectId)) {
            throw new RuntimeException("Project not found with ID: " + projectId);
        }
        long total = vulnerabilityRepository.countRealVulnerabilitiesByProjectId(projectId);
        long active = vulnerabilityRepository.countActiveVulnerabilitiesByProjectId(projectId);
        return new com.audit.dto.ProjectVulnerabilitySummaryDto(projectId, total, active);
    }

    public com.audit.dto.ProjectVulnerabilitySummaryDto getVulnerabilitySummary(Long projectId, User user) {
        Project project = projectRepository.findById(projectId)
                .orElseThrow(() -> new RuntimeException("Project not found with ID: " + projectId));
        assertProjectAccessible(project, user);
        return getVulnerabilitySummary(projectId);
    }

    private void assertProjectAccessible(Project project, User user) {
        if (project.getSystem() == null || project.getSystem().getId() == null) {
            throw new org.springframework.security.access.AccessDeniedException(
                    "Project has no accessible system: " + project.getId());
        }
        businessLineAccessService.assertSystemAccessible(user, project.getSystem().getId());
    }
}
