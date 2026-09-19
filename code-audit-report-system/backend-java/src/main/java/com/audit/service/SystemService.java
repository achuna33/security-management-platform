package com.audit.service;

import com.audit.model.File;
import com.audit.model.Project;
import com.audit.model.Requirement;
import com.audit.model.RequirementReview;
import com.audit.model.Report;
import com.audit.model.System;
import com.audit.model.User;
import com.audit.model.UserBusinessLineOverride;
import com.audit.model.Vulnerability;
import com.audit.repository.FileRepository;
import com.audit.repository.ProjectRepository;
import com.audit.repository.ReportRepository;
import com.audit.repository.RequirementRepository;
import com.audit.repository.RequirementReviewRepository;
import com.audit.repository.SystemRepository;
import com.audit.repository.UserBusinessLineOverrideRepository;
import com.audit.repository.UserRepository;
import com.audit.repository.VulnerabilityRepository;
import org.apache.poi.ss.usermodel.*;
import org.apache.poi.xssf.usermodel.XSSFWorkbook;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;
import org.springframework.web.multipart.MultipartFile;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Date;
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
    private UserBusinessLineOverrideRepository userBusinessLineOverrideRepository;

    @Autowired
    private UserRepository userRepository;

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
        bindSystemOwner(system);
        validateRequiredFields(system);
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
        existingSystem.setSystemOwnerUserId(system.getSystemOwnerUserId());
        bindSystemOwner(existingSystem);
        existingSystem.setBusinessLine(system.getBusinessLine());
        existingSystem.setBusinessLineId(system.getBusinessLineId());
        existingSystem.setRepositoryUrl(system.getRepositoryUrl());
        existingSystem.setTestInfo(system.getTestInfo());
        existingSystem.setInternetFacing(system.getInternetFacing());
        validateRequiredFields(existingSystem);
        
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
        return systemRepository.findFirstBySystemNameOrderByIdAsc(loaded.getName()).orElse(null);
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
        return systemRepository.findFirstBySystemNameOrderByIdAsc(systemName);
    }

    public Optional<System> getSystemByUniqueSubsystemName(String subsystemName) {
        if (!StringUtils.hasText(subsystemName)) {
            return Optional.empty();
        }
        List<System> matches = systemRepository.findBySystemAbbreviationTrimmed(subsystemName.trim());
        if (matches.size() == 1) {
            return Optional.of(matches.get(0));
        }
        if (matches.size() > 1) {
            logger.warn("Subsystem name {} matches {} systems; skip automatic systemName normalization",
                    subsystemName, matches.size());
        }
        return Optional.empty();
    }

    public byte[] buildImportTemplate() throws IOException {
        // Keep the original columns stable and append the account column for old template compatibility.
        String[] headers = {"系统名称", "子系统名称", "系统负责人", "业务线名称", "源码仓库地址", "测试信息", "是否面向互联网", "系统负责人账号"};

        try (Workbook workbook = new XSSFWorkbook(); ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            Sheet sheet = workbook.createSheet("系统导入");
            Row headerRow = sheet.createRow(0);
            for (int i = 0; i < headers.length; i++) {
                headerRow.createCell(i).setCellValue(headers[i]);
                sheet.setColumnWidth(i, 22 * 256);
            }

            Sheet guideSheet = workbook.createSheet("填写说明");
            String[][] guide = {
                    {"字段", "是否必填", "说明", "示例"},
                    {"系统名称", "是", "系统全称；同一系统可填写多行维护多个子系统", "核心交易系统"},
                    {"子系统名称", "是", "子系统名称或缩写；系统名称 + 子系统名称共同定位一条记录", "核心交易"},
                    {"系统负责人", "否", "兼容历史负责人姓名，可留空；优先填写系统负责人账号", "张三"},
                    {"业务线名称", "是", "不存在时将自动创建业务线（兼容旧列名「战队名称」「归属业务线」）", "核心业务线"},
                    {"源码仓库地址", "否", "代码仓库地址，可留空", "https://git.example.com/core-trade"},
                    {"测试信息", "否", "测试环境或测试说明，可留空", "测试环境：test.example.com"},
                    {"是否面向互联网", "是", "必须填写「是」或「否」", "否"},
                    {"系统负责人账号", "否", "已启用用户的登录账号，可留空", "zhangsan"},
                    {"", "", "", ""},
                    {"使用说明", "", "", ""},
                    {"1", "第 1 行必须是表头，请勿改列顺序", "", ""},
                    {"2", "从第 2 行起填写真实数据，每行一条子系统记录", "", ""},
                    {"3", "业务线名称若不存在会自动创建", "", ""},
                    {"4", "系统负责人、系统负责人账号、源码仓库地址、测试信息可留空，其余字段均必填", "", ""},
                    {"5", "新增导入：系统名称 + 子系统名称已存在时跳过；同系统不同子系统会新增", "", ""},
                    {"6", "覆盖导入：系统名称 + 子系统名称已存在时覆盖更新；不存在时新增", "", ""},
            };
            for (int r = 0; r < guide.length; r++) {
                Row row = guideSheet.createRow(r);
                for (int c = 0; c < guide[r].length; c++) {
                    row.createCell(c).setCellValue(guide[r][c]);
                }
            }
            guideSheet.setColumnWidth(0, 18 * 256);
            guideSheet.setColumnWidth(1, 12 * 256);
            guideSheet.setColumnWidth(2, 40 * 256);
            guideSheet.setColumnWidth(3, 36 * 256);

            workbook.write(out);
            return out.toByteArray();
        }
    }
    
    public enum SystemImportMode {
        CREATE_ONLY,
        OVERWRITE;

        public static SystemImportMode from(String value) {
            if ("overwrite".equalsIgnoreCase(value) || "cover".equalsIgnoreCase(value)) {
                return OVERWRITE;
            }
            return CREATE_ONLY;
        }
    }

    public static class SystemImportResult {
        private int created;
        private int updated;
        private int skipped;
        private int failed;

        public int getCreated() {
            return created;
        }

        public int getUpdated() {
            return updated;
        }

        public int getSkipped() {
            return skipped;
        }

        public int getFailed() {
            return failed;
        }

        private void incrementCreated() {
            created++;
        }

        private void incrementUpdated() {
            updated++;
        }

        private void incrementSkipped() {
            skipped++;
        }

        private void incrementFailed() {
            failed++;
        }

        public String toMessage() {
            return String.format("系统导入完成：新增 %d 条，覆盖 %d 条，跳过 %d 条，失败 %d 条",
                    created, updated, skipped, failed);
        }
    }

    // 批量导入系统
    public SystemImportResult importSystems(MultipartFile file, User user) throws IOException {
        return importSystems(file, user, SystemImportMode.CREATE_ONLY);
    }

    // 批量导入系统
    public SystemImportResult importSystems(MultipartFile file, User user, SystemImportMode mode) throws IOException {
        logger.info("Starting system import from file");
        SystemImportMode effectiveMode = mode != null ? mode : SystemImportMode.CREATE_ONLY;
        SystemImportResult result = new SystemImportResult();
        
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
                        result.incrementSkipped();
                        continue;
                    }
                    system.setSystemName(getCellString(systemNameCell));
                    if (!StringUtils.hasText(system.getSystemName())) {
                        logger.warn("Skipping row {}: systemName is blank", i + 1);
                        result.incrementSkipped();
                        continue;
                    }
                    
                    // 子系统名称（必填；兼容旧列「系统简称」）
                    Cell systemAbbreviationCell = row.getCell(1);
                    if (systemAbbreviationCell == null || !StringUtils.hasText(getCellString(systemAbbreviationCell))) {
                        logger.warn("Skipping row {}: subsystem name is required", i + 1);
                        result.incrementSkipped();
                        continue;
                    }
                    system.setSystemAbbreviation(getCellString(systemAbbreviationCell));
                    
                    // 系统负责人（选填）
                    Cell systemOwnerCell = row.getCell(2);
                    String systemOwner = systemOwnerCell != null ? getCellString(systemOwnerCell) : "";
                    system.setSystemOwner(systemOwner);
                    String ownerUsername = getOwnerUsernameFromImportHeader(sheet, row);
                    if (StringUtils.hasText(ownerUsername)) {
                        system.setSystemOwnerUserId(resolveActiveUserId(ownerUsername));
                        system.setSystemOwner(ownerUsername);
                    }

                    Optional<System> existing = systemRepository
                            .findFirstBySystemNameAndSystemAbbreviationOrderByIdAsc(
                                    system.getSystemName(), system.getSystemAbbreviation());
                    if (existing.isPresent() && effectiveMode == SystemImportMode.CREATE_ONLY) {
                        logger.info("Skipping row {}: system {} / subsystem {} already exists",
                                i + 1, system.getSystemName(), system.getSystemAbbreviation());
                        result.incrementSkipped();
                        continue;
                    }
                    
                    // 业务线名称（必填；不存在则自动创建；兼容旧列「战队名称」「归属业务线」）
                    Cell businessLineCell = row.getCell(3);
                    if (businessLineCell == null || !StringUtils.hasText(getCellString(businessLineCell))) {
                        logger.warn("Skipping row {}: team name is required", i + 1);
                        result.incrementSkipped();
                        continue;
                    }
                    String businessLineName = getCellString(businessLineCell).trim();
                    boolean createdNew = !businessLineService.existsByName(businessLineName);
                    com.audit.model.BusinessLine bl = businessLineService.findOrCreateEnabledByName(businessLineName);
                    if (createdNew) {
                        grantBusinessLineAccessIfNeeded(user, bl.getName());
                        logger.info("Auto-created team on system import: {}", bl.getName());
                    }
                    businessLineAccessService.assertBusinessLineAccessible(user, bl.getName());
                    system.setBusinessLineId(bl.getId());
                    system.setBusinessLine(bl.getName());
                    
                    // 源码仓库地址（选填）
                    Cell repositoryUrlCell = row.getCell(4);
                    if (repositoryUrlCell != null) {
                        String url = getCellString(repositoryUrlCell);
                        system.setRepositoryUrl(StringUtils.hasText(url) ? url : null);
                    }

                    // 测试信息（选填）
                    Cell testInfoCell = row.getCell(5);
                    String testInfo = testInfoCell != null ? getCellString(testInfoCell) : "";
                    system.setTestInfo(testInfo);

                    // 是否面向互联网（必填）
                    Cell internetFacingCell = row.getCell(6);
                    system.setInternetFacing(parseInternetFacing(
                            internetFacingCell != null ? getCellString(internetFacingCell) : ""));
                    
                    // 保存系统
                    if (existing.isPresent()) {
                        System existingSystem = existing.get();
                        businessLineAccessService.assertSystemAccessible(user, existingSystem.getId());
                        existingSystem.setSystemAbbreviation(system.getSystemAbbreviation());
                        existingSystem.setSystemOwner(system.getSystemOwner());
                        existingSystem.setSystemOwnerUserId(system.getSystemOwnerUserId());
                        existingSystem.setBusinessLineId(system.getBusinessLineId());
                        existingSystem.setBusinessLine(system.getBusinessLine());
                        existingSystem.setRepositoryUrl(system.getRepositoryUrl());
                        existingSystem.setTestInfo(system.getTestInfo());
                        existingSystem.setInternetFacing(system.getInternetFacing());
                        systemRepository.save(existingSystem);
                        result.incrementUpdated();
                        logger.debug("Overwrote imported system: {}", system.getSystemName());
                    } else {
                        bindSystemOwner(system);
                        systemRepository.save(system);
                        result.incrementCreated();
                        logger.debug("Imported new system: {}", system.getSystemName());
                    }
                    
                } catch (Exception e) {
                    result.incrementFailed();
                    logger.error("Error importing row {}: {}", i + 1, e.getMessage());
                    // 继续处理下一行
                }
            }
            
            workbook.close();
            logger.info("System import completed successfully: {}", result.toMessage());
        }
        return result;
    }

    private void grantBusinessLineAccessIfNeeded(User user, String businessLineName) {
        if (user == null || businessLineAccessService.hasAllAccess(user)) {
            return;
        }
        boolean alreadyGranted = userBusinessLineOverrideRepository.findByUserId(user.getId()).stream()
                .anyMatch(o -> businessLineName.equals(o.getBusinessLine())
                        && UserBusinessLineOverride.GRANT.equals(o.getOverrideType()));
        if (alreadyGranted) {
            return;
        }
        UserBusinessLineOverride assignment = new UserBusinessLineOverride();
        assignment.setUser(user);
        assignment.setBusinessLine(businessLineName);
        assignment.setOverrideType(UserBusinessLineOverride.GRANT);
        assignment.setCreatedAt(new Date());
        userBusinessLineOverrideRepository.save(assignment);
    }

    private static String getCellString(Cell cell) {
        if (cell == null) {
            return "";
        }
        DataFormatter formatter = new DataFormatter();
        return formatter.formatCellValue(cell).trim();
    }

    private static Boolean parseInternetFacing(String raw) {
        if (!StringUtils.hasText(raw)) {
            throw new IllegalArgumentException("是否面向互联网不能为空，请填写「是」或「否」");
        }
        String trimmed = raw.trim();
        String v = trimmed.toLowerCase();
        if ("是".equals(trimmed) || "true".equals(v) || "1".equals(v) || "y".equals(v) || "yes".equals(v)) {
            return Boolean.TRUE;
        }
        if ("否".equals(trimmed) || "false".equals(v) || "0".equals(v) || "n".equals(v) || "no".equals(v)) {
            return Boolean.FALSE;
        }
        throw new IllegalArgumentException("是否面向互联网仅支持填写「是」或「否」，当前值: " + trimmed);
    }

    private void validateRequiredFields(System system) {
        if (system == null) {
            throw new IllegalArgumentException("系统信息不能为空");
        }
        if (!StringUtils.hasText(system.getSystemName())) {
            throw new IllegalArgumentException("系统名称不能为空");
        }
        if (!StringUtils.hasText(system.getSystemAbbreviation())) {
            throw new IllegalArgumentException("子系统名称不能为空");
        }
        if (!StringUtils.hasText(system.getBusinessLine()) && system.getBusinessLineId() == null) {
            throw new IllegalArgumentException("业务线名称不能为空");
        }
        if (system.getInternetFacing() == null) {
            throw new IllegalArgumentException("请选择是否面向互联网");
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

    private void bindSystemOwner(System system) {
        if (system == null) {
            return;
        }
        if (system.getSystemOwnerUserId() == null && StringUtils.hasText(system.getSystemOwner())) {
            userRepository.findByUsername(system.getSystemOwner().trim())
                    .filter(owner -> owner.getStatus() == null || owner.getStatus() == User.UserStatus.active)
                    .ifPresent(owner -> system.setSystemOwnerUserId(owner.getId()));
        }
        if (system.getSystemOwnerUserId() == null) {
            return;
        }
        User owner = userRepository.findById(system.getSystemOwnerUserId())
                .orElseThrow(() -> new IllegalArgumentException("系统负责人账号不存在"));
        if (owner.getStatus() != null && owner.getStatus() != User.UserStatus.active) {
            throw new IllegalArgumentException("系统负责人账号已停用");
        }
        system.setSystemOwnerUserId(owner.getId());
        system.setSystemOwner(owner.getUsername());
    }

    private Long resolveActiveUserId(String username) {
        User owner = userRepository.findByUsername(username.trim())
                .orElseThrow(() -> new IllegalArgumentException("系统负责人账号不存在：" + username));
        if (owner.getStatus() != null && owner.getStatus() != User.UserStatus.active) {
            throw new IllegalArgumentException("系统负责人账号已停用：" + username);
        }
        return owner.getId();
    }

    private String getOwnerUsernameFromImportHeader(Sheet sheet, Row row) {
        Row header = sheet.getRow(0);
        if (header == null) {
            return "";
        }
        for (int index = 0; index < header.getLastCellNum(); index++) {
            String title = getCellString(header.getCell(index));
            if ("系统负责人账号".equals(title) || "负责人账号".equals(title)) {
                return getCellString(row.getCell(index));
            }
        }
        return "";
    }
}
