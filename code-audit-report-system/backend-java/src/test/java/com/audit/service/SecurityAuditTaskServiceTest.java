package com.audit.service;

import com.audit.model.Project;
import com.audit.model.Requirement;
import com.audit.model.RequirementReview;
import com.audit.model.SecurityAuditTask;
import com.audit.model.SecurityDesign;
import com.audit.model.System;
import com.audit.model.User;
import com.audit.repository.SecurityAuditTaskRepository;
import com.audit.repository.UserRepository;
import com.audit.util.RoleConstants;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Arrays;
import java.util.Collections;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class SecurityAuditTaskServiceTest {

    @Mock
    private SecurityAuditTaskRepository securityAuditTaskRepository;

    @Mock
    private SecurityDesignService securityDesignService;

    @Mock
    private UserRepository userRepository;

    @Mock
    private NotificationService notificationService;

    @InjectMocks
    private SecurityAuditTaskService securityAuditTaskService;

    private Requirement requirement;
    private RequirementReview review;
    private User creator;
    private SecurityDesign design;

    @BeforeEach
    void setUp() {
        System system = new System();
        system.setId(10L);
        system.setSystemName("支付系统");

        Project project = new Project();
        project.setId(20L);
        project.setName("支付系统审计项目");

        requirement = new Requirement();
        requirement.setId(100L);
        requirement.setName("登录改造");
        requirement.setSystem(system);
        requirement.setProject(project);

        review = new RequirementReview();
        review.setRequirementId(100L);
        review.setReviewStatus("completed");
        review.setSelectedItems(Arrays.asList(1, 2));
        review.setReviewComments("经分析，本版本涉及安全需求");

        creator = new User();
        creator.setId(1L);
        creator.setUsername("reviewer");
        creator.setRole(RoleConstants.CODE_AUDITOR);

        design = new SecurityDesign();
        design.setId(1L);
        design.setName("身份认证");
        design.setTestType("黑盒测试");
        design.setTestSolution("验证登录失败锁定策略");
    }

    @Test
    void createFromCompletedReview_createsTaskWhenDesignsSelected() {
        when(securityDesignService.getSecurityDesignById(1L)).thenReturn(Optional.of(design));
        SecurityDesign design2 = new SecurityDesign();
        design2.setId(2L);
        design2.setName("会话管理");
        design2.setTestType("代码审计");
        design2.setTestSolution("检查会话超时配置");
        when(securityDesignService.getSecurityDesignById(2L)).thenReturn(Optional.of(design2));
        when(securityAuditTaskRepository.findByRequirementId(100L)).thenReturn(Optional.empty());
        when(securityAuditTaskRepository.save(any(SecurityAuditTask.class))).thenAnswer(inv -> {
            SecurityAuditTask task = inv.getArgument(0);
            task.setId(500L);
            return task;
        });

        Optional<SecurityAuditTask> result =
                securityAuditTaskService.createFromCompletedReview(requirement, review, creator);

        assertTrue(result.isPresent());
        ArgumentCaptor<SecurityAuditTask> captor = ArgumentCaptor.forClass(SecurityAuditTask.class);
        verify(securityAuditTaskRepository).save(captor.capture());
        SecurityAuditTask saved = captor.getValue();
        assertEquals(100L, saved.getRequirementId());
        assertEquals("安全测试：登录改造", saved.getTitle());
        assertEquals(SecurityAuditTaskService.STATUS_PENDING, saved.getStatus());
        assertEquals("支付系统", saved.getSystemName());
        assertEquals("支付系统审计项目", saved.getProjectName());
        assertTrue(saved.getSelectedDesignNames().contains("身份认证"));
        assertTrue(saved.getDescription().contains("黑盒测试"));
        verify(notificationService).notifySuperAdmins(
                eq("security_audit_created"),
                anyString(),
                anyString(),
                eq("security_audit_task"),
                eq(500L));
    }

    @Test
    void createFromCompletedReview_skipsWhenNoDesignsSelected() {
        review.setSelectedItems(Collections.emptyList());

        Optional<SecurityAuditTask> result =
                securityAuditTaskService.createFromCompletedReview(requirement, review, creator);

        assertFalse(result.isPresent());
        verify(securityAuditTaskRepository, never()).save(any());
        verify(notificationService, never()).notifySuperAdmins(
                anyString(), anyString(), anyString(), anyString(), anyLong());
    }

    @Test
    void createFromCompletedReview_skipsWhenNotInvolvingSecurity() {
        review.setReviewComments("经评估不涉及安全需求");

        Optional<SecurityAuditTask> result =
                securityAuditTaskService.createFromCompletedReview(requirement, review, creator);

        assertFalse(result.isPresent());
        verify(securityAuditTaskRepository, never()).save(any());
    }

    @Test
    void createFromCompletedReview_skipsWhenReviewNotCompleted() {
        review.setReviewStatus("in_progress");

        Optional<SecurityAuditTask> result =
                securityAuditTaskService.createFromCompletedReview(requirement, review, creator);

        assertFalse(result.isPresent());
        verify(securityAuditTaskRepository, never()).save(any());
    }

    @Test
    void createFromCompletedReview_updatesExistingTaskIdempotently() {
        when(securityDesignService.getSecurityDesignById(1L)).thenReturn(Optional.of(design));
        when(securityDesignService.getSecurityDesignById(2L)).thenReturn(Optional.empty());

        SecurityAuditTask existing = new SecurityAuditTask();
        existing.setId(501L);
        existing.setRequirementId(100L);
        existing.setStatus(SecurityAuditTaskService.STATUS_CANCELLED);
        existing.setTitle("旧标题");
        when(securityAuditTaskRepository.findByRequirementId(100L)).thenReturn(Optional.of(existing));
        when(securityAuditTaskRepository.save(any(SecurityAuditTask.class))).thenAnswer(inv -> inv.getArgument(0));

        Optional<SecurityAuditTask> result =
                securityAuditTaskService.createFromCompletedReview(requirement, review, creator);

        assertTrue(result.isPresent());
        assertEquals(SecurityAuditTaskService.STATUS_PENDING, result.get().getStatus());
        assertEquals("安全测试：登录改造", result.get().getTitle());
        verify(notificationService, never()).notifySuperAdmins(
                anyString(), anyString(), anyString(), anyString(), anyLong());
    }

    @Test
    void assign_rejectsNonSecurityRole() {
        SecurityAuditTask task = new SecurityAuditTask();
        task.setId(1L);
        task.setTitle("安全测试：登录改造");
        task.setStatus(SecurityAuditTaskService.STATUS_PENDING);
        when(securityAuditTaskRepository.findById(1L)).thenReturn(Optional.of(task));

        User developer = new User();
        developer.setId(9L);
        developer.setUsername("dev");
        developer.setRole(RoleConstants.DEVELOPER);
        when(userRepository.findById(9L)).thenReturn(Optional.of(developer));

        assertThrows(IllegalArgumentException.class,
                () -> securityAuditTaskService.assign(1L, 9L));
        verify(securityAuditTaskRepository, never()).save(any());
    }

    @Test
    void assign_setsAssigneeAndNotifies() {
        SecurityAuditTask task = new SecurityAuditTask();
        task.setId(1L);
        task.setTitle("安全测试：登录改造");
        task.setStatus(SecurityAuditTaskService.STATUS_PENDING);
        when(securityAuditTaskRepository.findById(1L)).thenReturn(Optional.of(task));

        User auditor = new User();
        auditor.setId(3L);
        auditor.setUsername("auditor");
        auditor.setRole(RoleConstants.CODE_AUDITOR);
        when(userRepository.findById(3L)).thenReturn(Optional.of(auditor));
        when(securityAuditTaskRepository.save(any(SecurityAuditTask.class))).thenAnswer(inv -> inv.getArgument(0));

        securityAuditTaskService.assign(1L, 3L);

        assertEquals(3L, task.getAssigneeId());
        assertEquals("auditor", task.getAssigneeName());
        assertEquals(SecurityAuditTaskService.STATUS_IN_PROGRESS, task.getStatus());
        verify(notificationService).notifyUser(
                eq(3L),
                eq("security_audit_assigned"),
                anyString(),
                anyString(),
                eq("security_audit_task"),
                eq(1L));
    }

    @Test
    void updateStatus_rejectsInvalidStatus() {
        SecurityAuditTask task = new SecurityAuditTask();
        task.setId(1L);
        when(securityAuditTaskRepository.findById(1L)).thenReturn(Optional.of(task));

        assertThrows(IllegalArgumentException.class,
                () -> securityAuditTaskService.updateStatus(1L, "done", null));
    }
}
