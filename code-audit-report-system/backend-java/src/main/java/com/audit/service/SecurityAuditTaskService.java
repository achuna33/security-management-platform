package com.audit.service;

import com.audit.dto.SecurityAuditTaskDto;
import com.audit.model.Requirement;
import com.audit.model.RequirementReview;
import com.audit.model.SecurityAuditTask;
import com.audit.model.SecurityDesign;
import com.audit.model.User;
import com.audit.repository.SecurityAuditTaskRepository;
import com.audit.repository.UserRepository;
import com.audit.util.RoleConstants;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

@Service
public class SecurityAuditTaskService {
    private static final Logger logger = LoggerFactory.getLogger(SecurityAuditTaskService.class);

    public static final String STATUS_PENDING = "pending";
    public static final String STATUS_IN_PROGRESS = "in_progress";
    public static final String STATUS_COMPLETED = "completed";
    public static final String STATUS_CANCELLED = "cancelled";

    private static final Set<String> SECURITY_ROLES = new HashSet<>(Arrays.asList(
            RoleConstants.CODE_AUDITOR,
            RoleConstants.PENETRATION_TESTER,
            RoleConstants.SUPER_ADMIN
    ));

    @Autowired
    private SecurityAuditTaskRepository securityAuditTaskRepository;

    @Autowired
    private SecurityDesignService securityDesignService;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private NotificationService notificationService;

    /**
     * 需求评审完成且勾选了安全设计项时，为安全人员创建审计任务。
     * 同一需求幂等：已存在则更新设计摘要，不重复建单。
     *
     * @return 创建或更新后的任务；若不涉及安全测试则返回 empty
     */
    @Transactional
    public Optional<SecurityAuditTask> createFromCompletedReview(
            Requirement requirement,
            RequirementReview review,
            User createdBy) {
        if (requirement == null || review == null) {
            return Optional.empty();
        }
        if (!"completed".equals(review.getReviewStatus())) {
            logger.debug("Skip audit task: review not completed for requirement {}", requirement.getId());
            return Optional.empty();
        }
        if (review.getSelectedItems() == null || review.getSelectedItems().isEmpty()) {
            logger.info("Skip audit task: no security designs selected for requirement {}", requirement.getId());
            return Optional.empty();
        }
        if (review.getReviewComments() != null
                && review.getReviewComments().contains("经评估不涉及安全需求")) {
            logger.info("Skip audit task: review marked as not involving security for requirement {}",
                    requirement.getId());
            return Optional.empty();
        }

        List<Long> designIds = review.getSelectedItems().stream()
                .map(Number::longValue)
                .distinct()
                .collect(Collectors.toList());

        List<SecurityDesign> designs = new ArrayList<>();
        for (Long designId : designIds) {
            securityDesignService.getSecurityDesignById(designId).ifPresent(designs::add);
        }
        if (designs.isEmpty()) {
            logger.warn("Skip audit task: selected design IDs not found for requirement {}", requirement.getId());
            return Optional.empty();
        }

        String designNames = designs.stream()
                .map(SecurityDesign::getName)
                .filter(n -> n != null && !n.trim().isEmpty())
                .collect(Collectors.joining("、"));
        String description = buildDescription(requirement, designs);

        Optional<SecurityAuditTask> existing = securityAuditTaskRepository.findByRequirementId(requirement.getId());
        if (existing.isPresent()) {
            SecurityAuditTask task = existing.get();
            if (STATUS_CANCELLED.equals(task.getStatus())) {
                task.setStatus(STATUS_PENDING);
            }
            task.setSelectedDesignIds(designIds);
            task.setSelectedDesignNames(designNames);
            task.setDescription(description);
            task.setTitle(buildTitle(requirement));
            task.setRequirementName(requirement.getName());
            fillProjectAndSystem(task, requirement);
            task.setUpdatedAt(new Date());
            SecurityAuditTask saved = securityAuditTaskRepository.save(task);
            logger.info("Updated existing security audit task {} for requirement {}",
                    saved.getId(), requirement.getId());
            return Optional.of(saved);
        }

        SecurityAuditTask task = new SecurityAuditTask();
        task.setRequirementId(requirement.getId());
        task.setRequirementName(requirement.getName());
        fillProjectAndSystem(task, requirement);
        task.setTitle(buildTitle(requirement));
        task.setDescription(description);
        task.setSelectedDesignIds(designIds);
        task.setSelectedDesignNames(designNames);
        task.setStatus(STATUS_PENDING);
        if (createdBy != null) {
            task.setCreatedById(createdBy.getId());
            task.setCreatedByName(createdBy.getUsername());
        }
        task.setCreatedAt(new Date());
        task.setUpdatedAt(new Date());

        SecurityAuditTask saved = securityAuditTaskRepository.save(task);
        notifySecurityPersonnel(saved);
        logger.info("Created security audit task {} for requirement {}", saved.getId(), requirement.getId());
        return Optional.of(saved);
    }

    public List<SecurityAuditTaskDto> listTasks(String status, Long assigneeId) {
        List<SecurityAuditTask> tasks;
        if (assigneeId != null) {
            tasks = securityAuditTaskRepository.findByAssigneeIdOrderByCreatedAtDesc(assigneeId);
        } else if (status != null && !status.trim().isEmpty()) {
            tasks = securityAuditTaskRepository.findByStatusOrderByCreatedAtDesc(status.trim());
        } else {
            tasks = securityAuditTaskRepository.findAllByOrderByCreatedAtDesc();
        }
        return tasks.stream().map(this::toDto).collect(Collectors.toList());
    }

    public Optional<SecurityAuditTaskDto> getById(Long id) {
        return securityAuditTaskRepository.findById(id).map(this::toDto);
    }

    public Optional<SecurityAuditTaskDto> getByRequirementId(Long requirementId) {
        return securityAuditTaskRepository.findByRequirementId(requirementId).map(this::toDto);
    }

    @Transactional
    public SecurityAuditTaskDto updateStatus(Long id, String status, String resultNotes) {
        SecurityAuditTask task = securityAuditTaskRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("安全审计任务不存在: " + id));
        validateStatus(status);
        task.setStatus(status);
        if (resultNotes != null) {
            task.setResultNotes(resultNotes);
        }
        task.setUpdatedAt(new Date());
        return toDto(securityAuditTaskRepository.save(task));
    }

    @Transactional
    public SecurityAuditTaskDto assign(Long id, Long assigneeId) {
        SecurityAuditTask task = securityAuditTaskRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("安全审计任务不存在: " + id));
        if (assigneeId == null) {
            task.setAssigneeId(null);
            task.setAssigneeName(null);
        } else {
            User assignee = userRepository.findById(assigneeId)
                    .orElseThrow(() -> new IllegalArgumentException("指派用户不存在: " + assigneeId));
            if (!isSecurityRole(assignee.getRole())) {
                throw new IllegalArgumentException("只能指派给安全人员（代码审计/渗透测试/管理员）");
            }
            task.setAssigneeId(assignee.getId());
            task.setAssigneeName(assignee.getUsername());
            if (STATUS_PENDING.equals(task.getStatus())) {
                task.setStatus(STATUS_IN_PROGRESS);
            }
            notificationService.notifyUser(
                    assignee.getId(),
                    "security_audit_assigned",
                    "您有新的安全审计任务",
                    "任务「" + task.getTitle() + "」已指派给您，请及时处理。",
                    "security_audit_task",
                    task.getId());
        }
        task.setUpdatedAt(new Date());
        return toDto(securityAuditTaskRepository.save(task));
    }

    public List<User> listAssignableSecurityUsers() {
        return userRepository.findAll().stream()
                .filter(u -> isSecurityRole(u.getRole()))
                .filter(u -> u.getStatus() == null || u.getStatus() == User.UserStatus.active)
                .collect(Collectors.toList());
    }

    public SecurityAuditTaskDto toDto(SecurityAuditTask task) {
        SecurityAuditTaskDto dto = new SecurityAuditTaskDto();
        dto.setId(task.getId());
        dto.setRequirementId(task.getRequirementId());
        dto.setRequirementName(task.getRequirementName());
        dto.setProjectId(task.getProjectId());
        dto.setProjectName(task.getProjectName());
        dto.setSystemId(task.getSystemId());
        dto.setSystemName(task.getSystemName());
        dto.setTitle(task.getTitle());
        dto.setDescription(task.getDescription());
        dto.setSelectedDesignIds(task.getSelectedDesignIds());
        dto.setSelectedDesignNames(task.getSelectedDesignNames());
        dto.setStatus(task.getStatus());
        dto.setAssigneeId(task.getAssigneeId());
        dto.setAssigneeName(task.getAssigneeName());
        dto.setCreatedById(task.getCreatedById());
        dto.setCreatedByName(task.getCreatedByName());
        dto.setResultNotes(task.getResultNotes());
        dto.setCreatedAt(task.getCreatedAt());
        dto.setUpdatedAt(task.getUpdatedAt());
        return dto;
    }

    private void notifySecurityPersonnel(SecurityAuditTask task) {
        notificationService.notifySuperAdmins(
                "security_audit_created",
                "新的安全审计任务",
                "需求「" + nullToEmpty(task.getRequirementName()) + "」评审涉及安全测试，已创建审计任务，请及时处理。",
                "security_audit_task",
                task.getId());
    }

    private void fillProjectAndSystem(SecurityAuditTask task, Requirement requirement) {
        if (requirement.getProject() != null) {
            task.setProjectId(requirement.getProject().getId());
            task.setProjectName(requirement.getProject().getName());
        }
        if (requirement.getSystem() != null) {
            task.setSystemId(requirement.getSystem().getId());
            task.setSystemName(requirement.getSystem().getSystemName());
        }
    }

    private String buildTitle(Requirement requirement) {
        String name = requirement.getName() != null ? requirement.getName() : ("需求#" + requirement.getId());
        return "安全测试：" + name;
    }

    private String buildDescription(Requirement requirement, List<SecurityDesign> designs) {
        StringBuilder sb = new StringBuilder();
        sb.append("需求评审完成后自动创建的安全审计任务。\n\n");
        sb.append("需求：").append(nullToEmpty(requirement.getName())).append("\n");
        if (requirement.getSystem() != null) {
            sb.append("应用系统：").append(nullToEmpty(requirement.getSystem().getSystemName())).append("\n");
        }
        if (requirement.getProject() != null) {
            sb.append("审计项目：").append(nullToEmpty(requirement.getProject().getName())).append("\n");
        }
        sb.append("\n涉及安全设计与测试方案：\n");
        for (SecurityDesign design : designs) {
            sb.append("- ").append(nullToEmpty(design.getName()));
            if (design.getTestType() != null && !design.getTestType().trim().isEmpty()) {
                sb.append("（测试类型：").append(design.getTestType().trim()).append("）");
            }
            sb.append("\n");
            if (design.getTestSolution() != null && !design.getTestSolution().trim().isEmpty()) {
                sb.append("  测试方案：").append(design.getTestSolution().trim()).append("\n");
            }
        }
        return sb.toString();
    }

    private void validateStatus(String status) {
        if (status == null
                || (!STATUS_PENDING.equals(status)
                && !STATUS_IN_PROGRESS.equals(status)
                && !STATUS_COMPLETED.equals(status)
                && !STATUS_CANCELLED.equals(status))) {
            throw new IllegalArgumentException("无效的任务状态: " + status);
        }
    }

    private boolean isSecurityRole(String role) {
        return role != null && SECURITY_ROLES.contains(role.trim().toLowerCase());
    }

    private String nullToEmpty(String value) {
        return value == null ? "" : value;
    }
}
