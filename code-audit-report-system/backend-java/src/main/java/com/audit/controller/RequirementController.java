package com.audit.controller;

import com.audit.dto.RequirementDto;
import com.audit.model.Requirement;
import com.audit.model.User;
import com.audit.service.BusinessLineAccessService;
import com.audit.service.ProjectService;
import com.audit.service.RequirementService;
import com.audit.service.SystemService;
import com.audit.service.UserService;
import com.audit.util.SecurityUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Optional;

@RestController
@RequestMapping("/api/requirements")
public class RequirementController {
    private static final Logger logger = LoggerFactory.getLogger(RequirementController.class);
    
    @Autowired
    private RequirementService requirementService;
    
    @Autowired
    private ProjectService projectService;
    
    @Autowired
    private SystemService systemService;
    
    @Autowired
    private UserService userService;

    @Autowired
    private BusinessLineAccessService businessLineAccessService;
    
    @GetMapping
    public ResponseEntity<List<Requirement>> getAllRequirements(
            @RequestParam(value = "businessLine", required = false) String businessLine,
            @RequestParam(value = "systemName", required = false) String systemName,
            @RequestParam(value = "status", required = false) String status,
            @RequestParam(value = "result", required = false) String result) {
        
        User user = SecurityUtils.getCurrentUser();
        List<Requirement> requirements;
        
        if (businessLine != null || systemName != null || status != null || result != null) {
            requirements = requirementService.searchRequirementsForUser(user, businessLine, systemName, status, result);
        } else {
            requirements = requirementService.getAllRequirementsForUser(user);
        }
        
        logger.info("Fetched {} requirements for user {}", requirements.size(), user.getUsername());
        return new ResponseEntity<>(requirements, HttpStatus.OK);
    }
    
    @GetMapping("/{id}")
    public ResponseEntity<Object> getRequirementById(@PathVariable Long id) {
        User user = SecurityUtils.getCurrentUser();
        requirementService.assertRequirementAccessible(user, id);
        return requirementService.getRequirementById(id)
                .map(requirement -> new ResponseEntity<Object>(requirement, HttpStatus.OK))
                .orElse(new ResponseEntity<Object>("Requirement not found", HttpStatus.NOT_FOUND));
    }
    
    @PostMapping
    public ResponseEntity<Object> createRequirement(@RequestBody RequirementDto requirementDto) {
        logger.info("Creating new requirement: {}", requirementDto.getName());
        try {
            User user = SecurityUtils.getCurrentUser();
            Requirement requirement = convertToEntity(requirementDto, null);
            if (requirement.getSystem() != null) {
                businessLineAccessService.assertSystemAccessible(user, requirement.getSystem().getId());
            }
            Requirement createdRequirement = requirementService.createRequirement(requirement);
            return new ResponseEntity<>(createdRequirement, HttpStatus.CREATED);
        } catch (IllegalArgumentException e) {
            return new ResponseEntity<>(e.getMessage(), HttpStatus.BAD_REQUEST);
        } catch (Exception e) {
            logger.error("Error creating requirement: {}", e.getMessage());
            throw e;
        }
    }
    
    @PutMapping("/{id}")
    public ResponseEntity<Object> updateRequirement(@PathVariable Long id, @RequestBody RequirementDto requirementDto) {
        logger.info("Updating requirement with ID: {}", id);
        try {
            User user = SecurityUtils.getCurrentUser();
            requirementService.assertRequirementAccessible(user, id);
            Requirement existing = requirementService.getRequirementById(id)
                    .orElseThrow(() -> new IllegalArgumentException("Requirement not found with ID: " + id));
            Requirement requirementDetails = convertToEntity(requirementDto, existing);
            if (requirementDetails.getSystem() != null) {
                businessLineAccessService.assertSystemAccessible(user, requirementDetails.getSystem().getId());
            }
            Requirement updatedRequirement = requirementService.updateRequirement(id, requirementDetails);
            return new ResponseEntity<Object>(updatedRequirement, HttpStatus.OK);
        } catch (IllegalArgumentException e) {
            return new ResponseEntity<>(e.getMessage(), HttpStatus.BAD_REQUEST);
        } catch (Exception e) {
            logger.error("Error updating requirement: {}", e.getMessage());
            throw e;
        }
    }
    
    @DeleteMapping("/{id}")
    public ResponseEntity<Object> deleteRequirement(@PathVariable Long id) {
        User user = SecurityUtils.getCurrentUser();
        requirementService.assertRequirementAccessible(user, id);
        Optional<Requirement> requirement = requirementService.getRequirementById(id);
        if (requirement.isPresent()) {
            requirementService.deleteRequirement(id);
            return new ResponseEntity<Object>("Requirement deleted successfully", HttpStatus.OK);
        }
        return new ResponseEntity<Object>("Requirement not found with ID: " + id, HttpStatus.NOT_FOUND);
    }
    
    private Requirement convertToEntity(RequirementDto dto, Requirement existing) {
        Requirement requirement = new Requirement();
        requirement.setId(dto.getId());
        requirement.setName(dto.getName());
        requirement.setStatus(dto.getStatus());
        requirement.setReviewNotes(dto.getReviewNotes());

        Long systemId = dto.getSystemId();
        if (systemId == null && existing != null && existing.getSystem() != null) {
            systemId = existing.getSystem().getId();
        }
        if (systemId != null) {
            Optional<com.audit.model.System> system = systemService.getSystemById(systemId);
            if (system.isPresent()) {
                requirement.setSystem(system.get());
            } else {
                throw new IllegalArgumentException("System not found with ID: " + systemId);
            }
        } else if (existing != null && existing.getSystem() != null) {
            requirement.setSystem(existing.getSystem());
        }

        Long projectId = dto.getProjectId();
        if (projectId == null && existing != null && existing.getProject() != null) {
            projectId = existing.getProject().getId();
        }
        // 创建时前端可能只传 systemId；按系统绑定的项目自动补全
        // SAST 同步系统通常没有 Project，这里按需自动创建
        if (projectId == null && requirement.getSystem() != null) {
            com.audit.model.Project ensured = projectService.ensureProjectForSystem(requirement.getSystem());
            projectId = ensured.getId();
        }
        if (projectId != null) {
            Optional<com.audit.model.Project> project = projectService.getProjectById(projectId);
            if (project.isPresent()) {
                requirement.setProject(project.get());
            } else {
                throw new IllegalArgumentException("Project not found with ID: " + projectId);
            }
        } else if (existing == null) {
            throw new IllegalArgumentException("Project ID is required");
        }

        if (dto.getReviewerId() != null) {
            Optional<com.audit.model.User> reviewer = userService.getUserById(dto.getReviewerId());
            reviewer.ifPresent(requirement::setReviewer);
        } else if (existing != null) {
            requirement.setReviewer(existing.getReviewer());
        }

        return requirement;
    }
}
