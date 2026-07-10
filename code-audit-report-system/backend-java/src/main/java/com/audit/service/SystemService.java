package com.audit.service;

import com.audit.model.File;
import com.audit.model.Project;
import com.audit.model.Requirement;
import com.audit.model.RequirementReview;
import com.audit.model.Report;
import com.audit.model.System;
import com.audit.model.User;
import com.audit.model.Vulnerability;
import com.audit.repository.FileRepository;
import com.audit.repository.ProjectRepository;
import com.audit.repository.ReportRepository;
import com.audit.repository.RequirementRepository;
import com.audit.repository.RequirementReviewRepository;
import com.audit.repository.SystemRepository;
import com.audit.repository.VulnerabilityRepository;
import org.apache.poi.ss.usermodel.*;
import org.apache.poi.xssf.usermodel.XSSFWorkbook;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.multipart.MultipartFile;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

@Service
public class SystemService {
    private static final Logger logger = LoggerFactory.getLogger(SystemService.class);
    
    @Autowired
    private SystemRepository systemRepository;

    @Autowired
    private BusinessLineAccessService businessLineAccessService;

    @Autowired
    private BusinessLineService businessLineService;

    @Autowired
    private VulnerabilityRepository vulnerabilityRepository;

    @Autowired
    private RequirementRepository requirementRepository;

    @Autowired
    private RequirementReviewRepository requirementReviewRepository;

    @Autowired
    private FileRepository fileRepository;

    @Autowired
    private ProjectRepository projectRepository;

    @Autowired
    private ReportRepository reportRepository;
    
    // 创建系统（校验业务线权限）
    public System createSystem(System system, User user) {
        bindBusinessLine(system, user);
        logger.info("Creating new system: {}", system.getSystemName());
        System savedSystem = systemRepository.save(system);
        bindLinkedProject(savedSystem);
        logger.info("System created successfully with ID: {}", savedSystem.getId());
        return savedSystem;
    }
    
    // 获取当前用户可访问的系统
    public List<System> getAllSystems(User user) {
        logger.debug("Fetching accessible systems for user: {}", user != null ? user.getUsername() : "anonymous");
        return businessLineAccessService.getAccessibleSystems(user);
    }
    
    // 获取单个系统（无权限校验，内部使用）
    public Optional<System> getSystemById(Long id) {
        logger.debug("Finding system by ID: {}", id);
        return systemRepository.findById(id);
    }

    public Optional<System> getAccessibleSystemById(Long id, User user) {
        businessLineAccessService.assertSystemAccessible(user, id);
        return systemRepository.findById(id);
    }
    
    // 更新系统
    public System updateSystem(Long id, System system, User user) {
        businessLineAccessService.assertSystemAccessible(user, id);
        bindBusinessLine(system, user);
        logger.info("Updating system with ID: {}", id);
        // 检查系统是否存在
        System existingSystem = getSystemById(id)
                .orElseThrow(() -> {
                    logger.error("System not found with ID: {}", id);
                    return new RuntimeException("System not found with ID: " + id);
                });
        
        // 更新系统字段
        existingSystem.setSystemName(system.getSystemName());
        existingSystem.setSystemAbbreviation(system.getSystemAbbreviation());
        existingSystem.setSystemOwner(system.getSystemOwner());
        existingSystem.setBusinessLine(system.getBusinessLine());
        existingSystem.setBusinessLineId(system.getBusinessLineId());
        existingSystem.setRepositoryUrl(system.getRepositoryUrl());
        existingSystem.setTestInfo(system.getTestInfo());
        
        // 保存更新后的系统
        return systemRepository.save(existingSystem);
    }
    
    // 删除系统及其关联数据（漏洞、需求、评审、文件、项目、报告等）
    @Transactional
    public void deleteSystem(Long id, User user) {
        businessLineAccessService.assertSystemAccessible(user, id);
        System system = systemRepository.findById(id)
                .orElseThrow(() -> {
                    logger.error("System not found with ID: {}", id);
                    return new RuntimeException("System not found with ID: " + id);
                });

        logger.info("Deleting system {} (ID: {}) and all related data", system.getSystemName(), id);
        deleteSystemRelatedData(system);
        logger.info("System {} (ID: {}) deleted successfully", system.getSystemName(), id);
    }

    /**
     * 删除审计项目时，级联删除绑定的应用系统及其关联数据。
     * 若项目未绑定系统，则仅清理项目自身关联数据。
     */
    @Transactional
    public void deleteForLinkedProject(Project project, User user) {
        System system = resolveLinkedSystem(project);
        if (system != null) {
            businessLineAccessService.assertSystemAccessible(user, system.getId());
            logger.info("Deleting project {} (ID: {}) and linked system {} (ID: {})",
                    project.getName(), project.getId(), system.getSystemName(), system.getId());
            deleteSystemRelatedData(system);
        } else {
            logger.info("Deleting project {} (ID: {}) without linked system",
                    project.getName(), project.getId());
            deleteProjectRelatedData(project);
        }
    }

    /** 创建系统后，将同名审计项目绑定到该系统 */
    private void bindLinkedProject(System system) {
        if (system.getId() == null) {
            return;
        }
        if (projectRepository.findBySystemId(system.getId()).isPresent()) {
            return;
        }
        projectRepository.findFirstByName(system.getSystemName()).ifPresent(project -> {
            project.setSystem(system);
            projectRepository.save(project);
            logger.info("Bound project {} (ID: {}) to system {} (ID: {})",
                    project.getName(), project.getId(), system.getSystemName(), system.getId());
        });
    }

    private System resolveLinkedSystem(Project project) {
        Project loaded = projectRepository.findById(project.getId()).orElse(project);
        if (loaded.getSystem() != null && loaded.getSystem().getId() != null) {
            return systemRepository.findById(loaded.getSystem().getId()).orElse(null);
        }
        return systemRepository.findBySystemName(loaded.getName()).orElse(null);
    }

    private void deleteSystemRelatedData(System system) {
        String systemName = system.getSystemName();
        Long systemId = system.getId();

        deleteRequirementsForSystem(systemId);
        deleteVulnerabilitiesForSystem(systemName);
        deleteFilesForSystem(systemName);
        deleteProjectForSystem(systemName, systemId);
        systemRepository.delete(system);
    }

    private void deleteProjectRelatedData(Project project) {
        Long projectId = project.getId();
        String projectName = project.getName();

        List<RequirementReview> projectReviews = requirementReviewRepository.findByProjectId(projectId);
        if (!projectReviews.isEmpty()) {
            requirementReviewRepository.deleteAll(projectReviews);
            logger.info("Deleted {} requirement reviews for project ID {}", projectReviews.size(), projectId);
        }

        List<Requirement> projectRequirements = requirementRepository.findByProjectId(projectId);
        for (Requirement requirement : projectRequirements) {
            deleteRequirementReviewsForRequirement(requirement.getId());
        }
        if (!projectRequirements.isEmpty()) {
            requirementRepository.deleteAll(projectRequirements);
            logger.info("Deleted {} requirements for project ID {}", projectRequirements.size(), projectId);
        }

        Set<Long> vulnerabilityIds = new HashSet<>();
        for (Vulnerability vulnerability : vulnerabilityRepository.findByProjectId(projectId)) {
            vulnerabilityIds.add(vulnerability.getId());
        }
        for (Vulnerability vulnerability : vulnerabilityRepository.findBySystemName(projectName)) {
            vulnerabilityIds.add(vulnerability.getId());
        }
        for (Long vulnerabilityId : vulnerabilityIds) {
            vulnerabilityRepository.findById(vulnerabilityId).ifPresent(vulnerability -> {
                deleteFilesForVulnerability(vulnerability.getId());
                vulnerabilityRepository.delete(vulnerability);
            });
        }
        if (!vulnerabilityIds.isEmpty()) {
            logger.info("Deleted {} vulnerabilities for project {}", vulnerabilityIds.size(), projectName);
        }

        deleteFilesForSystem(projectName);

        List<Report> reports = reportRepository.findByProjectName(projectName);
        if (!reports.isEmpty()) {
            reportRepository.deleteAll(reports);
            logger.info("Deleted {} reports for project {}", reports.size(), projectName);
        }

        projectRepository.delete(project);
        logger.info("Deleted project {} (ID: {})", projectName, projectId);
    }

    private void deleteRequirementsForSystem(Long systemId) {
        List<Requirement> requirements = requirementRepository.findBySystemId(systemId);
        for (Requirement requirement : requirements) {
            deleteRequirementReviewsForRequirement(requirement.getId());
        }
        if (!requirements.isEmpty()) {
            requirementRepository.deleteAll(requirements);
            logger.info("Deleted {} requirements for system ID {}", requirements.size(), systemId);
        }

        List<RequirementReview> reviews = requirementReviewRepository.findBySystemId(systemId);
        if (!reviews.isEmpty()) {
            requirementReviewRepository.deleteAll(reviews);
            logger.info("Deleted {} requirement reviews for system ID {}", reviews.size(), systemId);
        }
    }

    private void deleteVulnerabilitiesForSystem(String systemName) {
        List<Vulnerability> vulnerabilities = vulnerabilityRepository.findBySystemName(systemName);
        for (Vulnerability vulnerability : vulnerabilities) {
            deleteFilesForVulnerability(vulnerability.getId());
            vulnerabilityRepository.delete(vulnerability);
        }
        if (!vulnerabilities.isEmpty()) {
            logger.info("Deleted {} vulnerabilities for system {}", vulnerabilities.size(), systemName);
        }
    }

    private void deleteFilesForVulnerability(Long vulnerabilityId) {
        List<File> files = fileRepository.findByVulnerabilityIdOrderByCreatedAtDesc(vulnerabilityId);
        for (File file : files) {
            deletePhysicalFile(file);
            fileRepository.delete(file);
        }
    }

    private void deleteFilesForSystem(String systemName) {
        List<File> files = fileRepository.findBySystemName(systemName);
        for (File file : files) {
            deletePhysicalFile(file);
            fileRepository.delete(file);
        }
        if (!files.isEmpty()) {
            logger.info("Deleted {} files for system {}", files.size(), systemName);
        }
    }

    private void deleteProjectForSystem(String systemName, Long systemId) {
        Optional<Project> projectOpt = projectRepository.findBySystemId(systemId);
        if (!projectOpt.isPresent()) {
            projectOpt = projectRepository.findFirstByName(systemName);
        }
        if (!projectOpt.isPresent()) {
            return;
        }

        Project project = projectOpt.get();
        Long projectId = project.getId();

        List<RequirementReview> projectReviews = requirementReviewRepository.findByProjectId(projectId);
        if (!projectReviews.isEmpty()) {
            requirementReviewRepository.deleteAll(projectReviews);
            logger.info("Deleted {} requirement reviews for project ID {}", projectReviews.size(), projectId);
        }

        List<Requirement> projectRequirements = requirementRepository.findByProjectId(projectId);
        for (Requirement requirement : projectRequirements) {
            deleteRequirementReviewsForRequirement(requirement.getId());
        }
        if (!projectRequirements.isEmpty()) {
            requirementRepository.deleteAll(projectRequirements);
            logger.info("Deleted {} requirements for project ID {}", projectRequirements.size(), projectId);
        }

        List<Report> reports = reportRepository.findByProjectName(systemName);
        if (!reports.isEmpty()) {
            reportRepository.deleteAll(reports);
            logger.info("Deleted {} reports for project {}", reports.size(), systemName);
        }

        projectRepository.delete(project);
        logger.info("Deleted project {} (ID: {}) for system {}", project.getName(), projectId, systemName);
    }

    private void deleteRequirementReviewsForRequirement(Long requirementId) {
        List<RequirementReview> reviews = requirementReviewRepository.findByRequirementId(requirementId);
        if (!reviews.isEmpty()) {
            requirementReviewRepository.deleteAll(reviews);
        }
    }

    private void deletePhysicalFile(File file) {
        if (file.getFilePath() == null) {
            return;
        }
        try {
            Path filePath = Paths.get(file.getFilePath());
            if (Files.exists(filePath)) {
                Files.delete(filePath);
            }
        } catch (IOException e) {
            logger.warn("Failed to delete physical file {}: {}", file.getFilePath(), e.getMessage());
        }
    }
    
    // 根据系统名称查询系统
    public Optional<System> getSystemBySastSystemId(Long sastSystemId) {
        if (sastSystemId == null) {
            return Optional.empty();
        }
        return systemRepository.findBySastSystemId(sastSystemId);
    }

    public Optional<System> getSystemBySystemName(String systemName) {
        logger.debug("Finding system by systemName: {}", systemName);
        return systemRepository.findBySystemName(systemName);
    }

    public byte[] buildImportTemplate() throws IOException {
        String[] headers = {"系统名称", "系统简称", "系统负责人", "归属业务线", "仓库信息", "测试信息"};
        String[] example = {"核心交易系统", "核心交易", "张三", "核心业务线", "https://git.example.com/core-trade", "测试环境：test.example.com"};

        try (Workbook workbook = new XSSFWorkbook(); ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            Sheet sheet = workbook.createSheet("系统导入");
            Row headerRow = sheet.createRow(0);
            for (int i = 0; i < headers.length; i++) {
                headerRow.createCell(i).setCellValue(headers[i]);
                sheet.setColumnWidth(i, 20 * 256);
            }
            Row exampleRow = sheet.createRow(1);
            for (int i = 0; i < example.length; i++) {
                exampleRow.createCell(i).setCellValue(example[i]);
            }

            Sheet guideSheet = workbook.createSheet("填写说明");
            String[][] guide = {
                    {"字段", "是否必填", "说明"},
                    {"系统名称", "是", "系统全称，建议唯一"},
                    {"系统简称", "是", "系统简称或缩写"},
                    {"系统负责人", "是", "负责人姓名"},
                    {"归属业务线", "是", "须与「业务线管理」中已启用业务线名称一致"},
                    {"仓库信息", "否", "代码仓库地址"},
                    {"测试信息", "否", "测试环境或测试说明"},
            };
            for (int r = 0; r < guide.length; r++) {
                Row row = guideSheet.createRow(r);
                for (int c = 0; c < guide[r].length; c++) {
                    row.createCell(c).setCellValue(guide[r][c]);
                    guideSheet.setColumnWidth(c, 24 * 256);
                }
            }

            workbook.write(out);
            return out.toByteArray();
        }
    }
    
    // 批量导入系统
    public void importSystems(MultipartFile file, User user) throws IOException {
        logger.info("Starting system import from file");
        
        try (InputStream inputStream = file.getInputStream()) {
            Workbook workbook = WorkbookFactory.create(inputStream);
            Sheet sheet = workbook.getSheetAt(0); // 假设数据在第一个工作表
            
            int rowCount = sheet.getLastRowNum();
            logger.info("Found {} rows in Excel file", rowCount);
            
            // 从第二行开始读取数据（第一行是标题）
            for (int i = 1; i <= rowCount; i++) {
                Row row = sheet.getRow(i);
                if (row == null) continue;
                
                try {
                    // 创建系统对象
                    System system = new System();
                    
                    // 读取单元格数据
                    // 系统名称（必填）
                    Cell systemNameCell = row.getCell(0);
                    if (systemNameCell == null) {
                        logger.warn("Skipping row {}: systemName is required", i + 1);
                        continue;
                    }
                    system.setSystemName(systemNameCell.getStringCellValue());
                    
                    // 系统简称（必填）
                    Cell systemAbbreviationCell = row.getCell(1);
                    if (systemAbbreviationCell == null) {
                        logger.warn("Skipping row {}: systemAbbreviation is required", i + 1);
                        continue;
                    }
                    system.setSystemAbbreviation(systemAbbreviationCell.getStringCellValue());
                    
                    // 系统负责人（必填）
                    Cell systemOwnerCell = row.getCell(2);
                    if (systemOwnerCell == null) {
                        logger.warn("Skipping row {}: systemOwner is required", i + 1);
                        continue;
                    }
                    system.setSystemOwner(systemOwnerCell.getStringCellValue());
                    
                    // 归属业务线（必填）
                    Cell businessLineCell = row.getCell(3);
                    if (businessLineCell == null) {
                        logger.warn("Skipping row {}: businessLine is required", i + 1);
                        continue;
                    }
                    String businessLine = businessLineCell.getStringCellValue();
                    com.audit.model.BusinessLine bl = businessLineService.requireEnabledBusinessLineByName(businessLine);
                    businessLineAccessService.assertBusinessLineAccessible(user, bl.getName());
                    system.setBusinessLineId(bl.getId());
                    system.setBusinessLine(bl.getName());
                    
                    // 仓库信息（选填）
                    Cell repositoryUrlCell = row.getCell(4);
                    if (repositoryUrlCell != null) {
                        system.setRepositoryUrl(repositoryUrlCell.getStringCellValue());
                    }
                    
                    // 测试信息（选填）
                    Cell testInfoCell = row.getCell(5);
                    if (testInfoCell != null) {
                        system.setTestInfo(testInfoCell.getStringCellValue());
                    }
                    
                    // 保存系统
                    systemRepository.save(system);
                    logger.debug("Imported system: {}", system.getSystemName());
                    
                } catch (Exception e) {
                    logger.error("Error importing row {}: {}", i + 1, e.getMessage());
                    // 继续处理下一行
                }
            }
            
            workbook.close();
            logger.info("System import completed successfully");
        }
    }

    private void bindBusinessLine(System system, User user) {
        com.audit.model.BusinessLine bl;
        if (system.getBusinessLineId() != null) {
            bl = businessLineService.requireEnabledBusinessLine(system.getBusinessLineId());
        } else {
            bl = businessLineService.requireEnabledBusinessLineByName(system.getBusinessLine());
        }
        businessLineAccessService.assertBusinessLineAccessible(user, bl.getName());
        system.setBusinessLineId(bl.getId());
        system.setBusinessLine(bl.getName());
    }
}