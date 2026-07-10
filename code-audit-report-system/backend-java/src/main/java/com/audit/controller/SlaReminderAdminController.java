package com.audit.controller;

import com.audit.dto.SlaReminderRunResultDto;
import com.audit.model.File;
import com.audit.model.Project;
import com.audit.model.System;
import com.audit.model.User;
import com.audit.model.Vulnerability;
import com.audit.repository.FileRepository;
import com.audit.repository.ProjectRepository;
import com.audit.repository.SystemRepository;
import com.audit.repository.UserRepository;
import com.audit.repository.VulnerabilityRepository;
import com.audit.service.OverdueReminderScheduler;
import com.audit.util.DateUtil;
import com.audit.util.DiscoveryTypeConstants;
import com.audit.util.VulnerabilityStatus;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.*;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.LocalDate;
import java.time.format.DateTimeFormatter;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api/admin/sla-reminder")
@PreAuthorize("hasRole('SUPER_ADMIN')")
public class SlaReminderAdminController {

    private static final String TEST_VULN_NAME = "SLA邮件测试漏洞";
    private static final String TEST_SYSTEM_NAME = "测试系统";

    @Autowired
    private OverdueReminderScheduler overdueReminderScheduler;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private VulnerabilityRepository vulnerabilityRepository;

    @Autowired
    private FileRepository fileRepository;

    @Autowired
    private SystemRepository systemRepository;

    @Autowired
    private ProjectRepository projectRepository;

    @PostMapping("/run")
    public ResponseEntity<SlaReminderRunResultDto> runReminders() {
        return ResponseEntity.ok(overdueReminderScheduler.runReminders());
    }

    /**
     * 为指定用户准备一条超期测试漏洞并立即触发 SLA 提醒（站内通知 + 邮件）。
     */
    @PostMapping("/test")
    public ResponseEntity<SlaReminderRunResultDto> runTest(@RequestBody(required = false) Map<String, Long> body) {
        Long resolvedUserId = body != null ? body.get("userId") : null;
        if (resolvedUserId == null) {
            resolvedUserId = userRepository.findByUsername("李明").map(User::getId).orElse(null);
        }
        if (resolvedUserId == null) {
            throw new IllegalArgumentException("未找到测试用户，请传入 userId");
        }

        final Long userId = resolvedUserId;
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new IllegalArgumentException("用户不存在: " + userId));
        if (!StringUtils.hasText(user.getEmail())) {
            throw new IllegalArgumentException("用户「" + user.getUsername() + "」未配置邮箱，无法测试邮件发送");
        }

        Vulnerability testVuln = findOrCreateOverdueTestVulnerability(user);
        SlaReminderRunResultDto result = overdueReminderScheduler.runReminders();
        result.setTestVulnerabilityId(testVuln.getId());
        result.setMessage(String.format("已为「%s」(%s) 触发 SLA 提醒，测试漏洞 ID=%d",
                user.getUsername(), user.getEmail(), testVuln.getId()));
        return ResponseEntity.ok(result);
    }

    /**
     * 清理 SLA 邮件测试数据：删除测试漏洞及仅用于测试的系统/项目。
     */
    @DeleteMapping("/test")
    @Transactional
    public ResponseEntity<Map<String, Object>> deleteTestData() {
        List<Vulnerability> testVulnerabilities = vulnerabilityRepository.findAll().stream()
                .filter(v -> TEST_VULN_NAME.equals(v.getName()))
                .collect(Collectors.toList());

        int deletedFiles = 0;
        for (Vulnerability vulnerability : testVulnerabilities) {
            deletedFiles += deleteVulnerabilityFiles(vulnerability.getId());
            vulnerabilityRepository.delete(vulnerability);
        }

        int deletedSystems = 0;
        int deletedProjects = 0;
        if (vulnerabilityRepository.findBySystemName(TEST_SYSTEM_NAME).isEmpty()) {
            deletedFiles += deleteSystemFiles(TEST_SYSTEM_NAME);

            Optional<System> testSystem = systemRepository.findBySystemName(TEST_SYSTEM_NAME);
            if (testSystem.isPresent()) {
                System system = testSystem.get();
                Optional<Project> project = projectRepository.findBySystemId(system.getId());
                if (!project.isPresent()) {
                    project = projectRepository.findFirstByName(TEST_SYSTEM_NAME);
                }
                if (project.isPresent()) {
                    projectRepository.delete(project.get());
                    deletedProjects = 1;
                }
                systemRepository.delete(system);
                deletedSystems = 1;
            } else {
                Optional<Project> project = projectRepository.findFirstByName(TEST_SYSTEM_NAME);
                if (project.isPresent()) {
                    projectRepository.delete(project.get());
                    deletedProjects = 1;
                }
            }
        }

        Map<String, Object> result = new HashMap<>();
        result.put("deletedVulnerabilities", testVulnerabilities.size());
        result.put("deletedFiles", deletedFiles);
        result.put("deletedSystems", deletedSystems);
        result.put("deletedProjects", deletedProjects);
        result.put("message", String.format("已清理 %d 条 SLA 测试漏洞", testVulnerabilities.size()));
        return ResponseEntity.ok(result);
    }

    private int deleteVulnerabilityFiles(Long vulnerabilityId) {
        List<File> files = fileRepository.findByVulnerabilityIdOrderByCreatedAtDesc(vulnerabilityId);
        for (File file : files) {
            deletePhysicalFile(file.getFilePath());
            fileRepository.delete(file);
        }
        return files.size();
    }

    private int deleteSystemFiles(String systemName) {
        List<File> files = fileRepository.findBySystemName(systemName);
        for (File file : files) {
            deletePhysicalFile(file.getFilePath());
            fileRepository.delete(file);
        }
        return files.size();
    }

    private void deletePhysicalFile(String filePath) {
        if (filePath == null) {
            return;
        }
        try {
            Path path = Paths.get(filePath);
            if (Files.exists(path)) {
                Files.delete(path);
            }
        } catch (IOException ignored) {
            // 测试数据清理时忽略物理文件删除失败
        }
    }

    private Vulnerability findOrCreateOverdueTestVulnerability(User user) {
        Optional<Vulnerability> existing = vulnerabilityRepository.findAll().stream()
                .filter(v -> TEST_VULN_NAME.equals(v.getName()))
                .filter(v -> user.getId().equals(v.getAssigneeId()))
                .filter(v -> VulnerabilityStatus.isActive(v.getStatus()))
                .findFirst();

        if (existing.isPresent()) {
            Vulnerability v = existing.get();
            v.setDueDate(yesterdayChinese());
            v.setStatus(VulnerabilityStatus.IN_PROGRESS);
            v.setFixStatus(VulnerabilityStatus.toFixStatus(VulnerabilityStatus.IN_PROGRESS));
            v.setDiscoveryType(DiscoveryTypeConstants.CODE_AUDIT);
            return vulnerabilityRepository.save(v);
        }

        Vulnerability v = new Vulnerability();
        v.setName(TEST_VULN_NAME);
        v.setSystemName("测试系统");
        v.setSystemVersion("1");
        v.setType("SQL注入");
        v.setSeverity("高危");
        v.setDiscoveryDate(DateUtil.getCurrentChineseDate());
        v.setDiscoveryType(DiscoveryTypeConstants.CODE_AUDIT);
        v.setAssigneeId(user.getId());
        v.setStatus(VulnerabilityStatus.IN_PROGRESS);
        v.setFixStatus(VulnerabilityStatus.toFixStatus(VulnerabilityStatus.IN_PROGRESS));
        v.setDueDate(yesterdayChinese());
        v.setSystemOwner("测试");
        return vulnerabilityRepository.save(v);
    }

    private String yesterdayChinese() {
        LocalDate yesterday = LocalDate.now().minusDays(1);
        return yesterday.format(DateTimeFormatter.ofPattern(DateUtil.CHINESE_DATE_FORMAT));
    }
}
