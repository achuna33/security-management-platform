package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.dto.BatchSystemDeleteItemResult;
import com.codeaudit.code_audit_backend.dto.BatchSystemDeleteResponse;
import com.codeaudit.code_audit_backend.entity.BusinessLine;
import com.codeaudit.code_audit_backend.entity.System;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.repository.BusinessLineRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.repository.SystemRepository;
import com.codeaudit.code_audit_backend.service.CodeRepositoryService;
import com.codeaudit.code_audit_backend.service.ProjectService;
import com.codeaudit.code_audit_backend.service.SystemService;
import com.codeaudit.code_audit_backend.integration.vulnops.VulnOpsSystemSyncService;
import org.apache.poi.ss.usermodel.Cell;
import org.apache.poi.ss.usermodel.DataFormatter;
import org.apache.poi.ss.usermodel.Row;
import org.apache.poi.ss.usermodel.Sheet;
import org.apache.poi.ss.usermodel.Workbook;
import org.apache.poi.ss.usermodel.WorkbookFactory;
import org.apache.poi.xssf.usermodel.XSSFWorkbook;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.multipart.MultipartFile;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.stream.Collectors;

@Service
public class SystemServiceImpl implements SystemService {

    private static final Logger logger = LoggerFactory.getLogger(SystemServiceImpl.class);
    private static final DataFormatter CELL_FORMATTER = new DataFormatter();

    @Autowired
    private SystemRepository systemRepository;
    @Autowired
    private BusinessLineRepository businessLineRepository;
    @Autowired
    private ProjectRepository projectRepository;
    @Autowired
    private ProjectService projectService;
    @Autowired
    private CodeRepositoryService codeRepositoryService;

    @Autowired(required = false)
    private VulnOpsSystemSyncService vulnOpsSystemSyncService;

    @Autowired
    private TransactionTemplate transactionTemplate;

    @Override
    public List<System> getAllSystems() {
        return systemRepository.findAll();
    }

    @Override
    public System getSystemById(Long id) {
        return systemRepository.findById(id).orElse(null);
    }

    @Override
    public System createSystem(System system) {
        validateRequiredFields(system);
        resolveBusinessLine(system);
        if (system.getInternetFacing() == null) {
            throw new IllegalArgumentException("请选择是否面向互联网");
        }
        System saved = systemRepository.save(system);
        triggerVulnOpsSync(saved.getId());
        return saved;
    }

    @Override
    public System updateSystem(Long id, System system) {
        System existingSystem = systemRepository.findById(id).orElse(null);
        if (existingSystem != null) {
            validateRequiredFields(system);
            existingSystem.setSystemName(system.getSystemName());
            existingSystem.setSystemShortName(system.getSystemShortName());
            existingSystem.setSystemOwner(system.getSystemOwner() == null ? "" : system.getSystemOwner());
            existingSystem.setRepositoryUrl(system.getRepositoryUrl());
            existingSystem.setTestInfo(system.getTestInfo());
            if (system.getInternetFacing() == null) {
                throw new IllegalArgumentException("请选择是否面向互联网");
            }
            existingSystem.setInternetFacing(system.getInternetFacing());
            if (system.getBusinessLineId() != null) {
                existingSystem.setBusinessLineId(system.getBusinessLineId());
                resolveBusinessLine(existingSystem);
            }
            System saved = systemRepository.save(existingSystem);
            triggerVulnOpsSync(saved.getId());
            return saved;
        }
        return null;
    }

    private void triggerVulnOpsSync(Long sastSystemId) {
        if (vulnOpsSystemSyncService != null && sastSystemId != null) {
            vulnOpsSystemSyncService.syncIfEnabled(sastSystemId);
        }
    }

    @Override
    @Transactional
    public void deleteSystem(Long id) {
        System existingSystem = systemRepository.findById(id).orElse(null);
        if (existingSystem == null) {
            return;
        }

        List<Project> projects = projectRepository.findBySystemId(id);
        for (Project project : projects) {
            Long projectId = project.getId();
            if (projectId != null) {
                projectService.deleteProject(projectId);
            }
        }
        if (existingSystem.getSystemName() != null) {
            codeRepositoryService.purgeRepositoriesBySystemName(existingSystem.getSystemName());
        }
        systemRepository.delete(existingSystem);
    }

    @Override
    public BatchSystemDeleteResponse deleteSystems(List<Long> systemIds) {
        BatchSystemDeleteResponse response = new BatchSystemDeleteResponse();
        List<Long> distinctIds = systemIds == null ? Collections.emptyList() : systemIds.stream()
                .filter(Objects::nonNull)
                .distinct()
                .collect(Collectors.toList());
        response.setTotal(distinctIds.size());
        for (Long id : distinctIds) {
            System system = systemRepository.findById(id).orElse(null);
            if (system == null) {
                response.getResults().add(BatchSystemDeleteItemResult.success(id, null, "系统不存在，视为已删除"));
                response.setDeleted(response.getDeleted() + 1);
                continue;
            }
            String systemName = system.getSystemName();
            try {
                // 逐系统独立事务：单个系统删除失败只回滚该系统，不影响其余系统
                transactionTemplate.executeWithoutResult(status -> deleteSystem(id));
                response.getResults().add(BatchSystemDeleteItemResult.success(id, systemName, "已删除"));
                response.setDeleted(response.getDeleted() + 1);
            } catch (Exception e) {
                logger.warn("批量删除系统失败, systemId={}, systemName={}", id, systemName, e);
                response.getResults().add(BatchSystemDeleteItemResult.failure(id, systemName, e.getMessage()));
                response.setFailed(response.getFailed() + 1);
            }
        }
        return response;
    }

    @Override
    public byte[] buildImportTemplate() throws IOException {
        String[] headers = {"系统名称", "子系统名称", "系统负责人", "业务线名称", "源码仓库地址", "测试信息", "是否面向互联网"};

        try (Workbook workbook = new XSSFWorkbook(); ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            Sheet sheet = workbook.createSheet("系统导入");
            // 第 1 行：表头（必须）；不在此表放示例数据，避免与表头混淆
            Row headerRow = sheet.createRow(0);
            for (int i = 0; i < headers.length; i++) {
                headerRow.createCell(i).setCellValue(headers[i]);
                sheet.setColumnWidth(i, 26 * 256);
            }

            Sheet guideSheet = workbook.createSheet("填写说明");
            String[][] guide = {
                    {"字段", "是否必填", "说明", "示例"},
                    {"系统名称", "是", "系统全称，建议唯一", "核心交易系统"},
                    {"子系统名称", "是", "子系统名称或缩写", "核心交易"},
                    {"系统负责人", "否", "负责人姓名，可留空", "张三"},
                    {"业务线名称", "是", "不存在时将自动创建业务线", "核心业务线"},
                    {"源码仓库地址", "否", "Git 仓库地址，可留空", "https://git.example.com/core-trade.git"},
                    {"测试信息", "否", "测试环境或测试说明，可留空", "测试环境: https://test.example.com"},
                    {"是否面向互联网", "是", "必须填写「是」或「否」", "否"},
                    {"", "", "", ""},
                    {"使用说明", "", "", ""},
                    {"1", "第 1 行必须是表头（系统名称/子系统名称/…），请勿改列名或列顺序", "", ""},
                    {"2", "从第 2 行起填写真实数据，每行一条系统", "", ""},
                    {"3", "业务线名称若不存在会自动创建，也可事先在「业务线管理」中维护", "", ""},
                    {"4", "系统负责人、源码仓库地址、测试信息可留空，其余字段均必填", "", ""},
                    {"5", "仅读取第一个工作表「系统导入」", "", ""},
            };
            for (int r = 0; r < guide.length; r++) {
                Row row = guideSheet.createRow(r);
                for (int c = 0; c < guide[r].length; c++) {
                    row.createCell(c).setCellValue(guide[r][c]);
                }
            }
            guideSheet.setColumnWidth(0, 18 * 256);
            guideSheet.setColumnWidth(1, 12 * 256);
            guideSheet.setColumnWidth(2, 55 * 256);
            guideSheet.setColumnWidth(3, 40 * 256);

            workbook.write(out);
            return out.toByteArray();
        }
    }

    @Override
    public Map<String, Object> importSystems(MultipartFile file) throws IOException {
        int total = 0;
        int success = 0;
        int failed = 0;
        List<String> errors = new ArrayList<String>();

        try (InputStream inputStream = file.getInputStream();
             Workbook workbook = WorkbookFactory.create(inputStream)) {
            Sheet sheet = workbook.getSheetAt(0);
            if (sheet == null) {
                throw new IllegalArgumentException("Excel 中没有工作表");
            }
            int lastRow = sheet.getLastRowNum();
            boolean legacyColumnOrder = isLegacyHeaderRow(sheet.getRow(0));

            for (int i = 1; i <= lastRow; i++) {
                Row row = sheet.getRow(i);
                if (row == null || isBlankRow(row)) {
                    continue;
                }
                // 若误把表头写在数据区，跳过
                if (isHeaderRow(row)) {
                    continue;
                }
                // 跳过仍保留的示例行
                if (isExampleRow(row)) {
                    continue;
                }
                total++;
                int excelRow = i + 1;
                try {
                    String systemName = legacyColumnOrder ? cellText(row.getCell(1)) : cellText(row.getCell(0));
                    String subsystemName = legacyColumnOrder ? cellText(row.getCell(2)) : cellText(row.getCell(1));
                    String systemOwner = legacyColumnOrder ? cellText(row.getCell(3)) : cellText(row.getCell(2));
                    String teamName = legacyColumnOrder ? cellText(row.getCell(0)) : cellText(row.getCell(3));
                    String repositoryUrl = cellText(row.getCell(4));
                    String testInfo = legacyColumnOrder ? "" : cellText(row.getCell(5));
                    String internetFacingText = legacyColumnOrder ? cellText(row.getCell(5)) : cellText(row.getCell(6));

                    if (isBlank(teamName)) {
                        throw new IllegalArgumentException("业务线名称不能为空");
                    }
                    if (isBlank(systemName)) {
                        throw new IllegalArgumentException("系统名称不能为空");
                    }
                    if (isBlank(subsystemName)) {
                        throw new IllegalArgumentException("子系统名称不能为空");
                    }

                    BusinessLine businessLine = findOrCreateTeam(teamName.trim());

                    System system = new System();
                    system.setSystemName(systemName.trim());
                    system.setSystemShortName(subsystemName.trim());
                    system.setSystemOwner(systemOwner == null ? "" : systemOwner.trim());
                    system.setBusinessLineId(businessLine.getId());
                    if (!isBlank(repositoryUrl)) {
                        system.setRepositoryUrl(repositoryUrl.trim());
                    }
                    if (!isBlank(testInfo)) {
                        system.setTestInfo(testInfo.trim());
                    }
                    system.setInternetFacing(parseInternetFacing(internetFacingText));
                    createSystem(system);
                    success++;
                } catch (Exception e) {
                    failed++;
                    String msg = "第" + excelRow + "行: " + e.getMessage();
                    errors.add(msg);
                    logger.warn("System import row failed: {}", msg);
                }
            }
        }

        if (total == 0 && errors.isEmpty()) {
            errors.add("未读取到有效数据行。请确认：第 1 行为表头，从第 2 行起填写数据；若保留了示例行请改为真实数据或删除。");
        }

        Map<String, Object> result = new HashMap<String, Object>();
        result.put("total", total);
        result.put("success", success);
        result.put("failed", failed);
        result.put("errors", errors);
        return result;
    }

    private BusinessLine findOrCreateTeam(String teamName) {
        return businessLineRepository.findByName(teamName).orElseGet(() -> {
            BusinessLine created = new BusinessLine();
            created.setName(teamName);
            created.setDescription("系统导入时自动创建");
            created.setType("business_line");
            created.setEnabled(Boolean.TRUE);
            created.setSortOrder(0);
            BusinessLine saved = businessLineRepository.save(created);
            logger.info("Auto-created team (business line) on system import: {}", teamName);
            return saved;
        });
    }

    private void validateRequiredFields(System system) {
        if (system == null) {
            throw new IllegalArgumentException("系统信息不能为空");
        }
        if (isBlank(system.getSystemName())) {
            throw new IllegalArgumentException("系统名称不能为空");
        }
        if (isBlank(system.getSystemShortName())) {
            throw new IllegalArgumentException("子系统名称不能为空");
        }
        if (system.getBusinessLineId() == null) {
            throw new IllegalArgumentException("请选择业务线名称");
        }
        if (system.getSystemOwner() == null) {
            system.setSystemOwner("");
        }
    }

    private static boolean isHeaderRow(Row row) {
        String col0 = cellText(row.getCell(0));
        // 「战队名称」为历史导出文件的表头字样（数据格式标记），非展示文案，保留兼容
        return "战队名称".equals(col0) || "系统名称".equals(col0);
    }

    private static boolean isLegacyHeaderRow(Row row) {
        // 「战队名称」在首列 = 旧列序格式标记（识别历史 Excel），保留以兼容旧文件导入
        String col0 = cellText(row == null ? null : row.getCell(0));
        return "战队名称".equals(col0);
    }

    private static boolean isExampleRow(Row row) {
        String col0 = cellText(row.getCell(0));
        String col1 = cellText(row.getCell(1));
        return "核心交易系统".equals(col0) || "核心交易系统".equals(col1);
    }

    /**
     * 解析「是否面向互联网」：是/true/1/y → true；否/false/0/n → false；空或其他抛错。
     */
    private static Boolean parseInternetFacing(String raw) {
        if (isBlank(raw)) {
            throw new IllegalArgumentException("是否面向互联网不能为空，请填写「是」或「否」");
        }
        String v = raw.trim().toLowerCase();
        if ("是".equals(raw.trim()) || "true".equals(v) || "1".equals(v) || "y".equals(v) || "yes".equals(v)) {
            return Boolean.TRUE;
        }
        if ("否".equals(raw.trim()) || "false".equals(v) || "0".equals(v) || "n".equals(v) || "no".equals(v)) {
            return Boolean.FALSE;
        }
        throw new IllegalArgumentException("是否面向互联网仅支持填写「是」或「否」，当前值: " + raw.trim());
    }

    private void resolveBusinessLine(System system) {
        Long businessLineId = system.getBusinessLineId();
        if (businessLineId == null) {
            throw new IllegalArgumentException("请选择业务线名称");
        }
        BusinessLine businessLine = businessLineRepository.findById(businessLineId)
                .orElseThrow(() -> new IllegalArgumentException("业务线不存在，ID: " + businessLineId));
        if (Boolean.FALSE.equals(businessLine.getEnabled())) {
            throw new IllegalArgumentException("所选业务线已停用");
        }
        system.setBusinessLineEntity(businessLine);
    }

    private static String cellText(Cell cell) {
        if (cell == null) {
            return "";
        }
        return CELL_FORMATTER.formatCellValue(cell).trim();
    }

    private static boolean isBlank(String value) {
        return value == null || value.trim().isEmpty();
    }

    private static boolean isBlankRow(Row row) {
        for (int c = 0; c <= 6; c++) {
            if (!isBlank(cellText(row.getCell(c)))) {
                return false;
            }
        }
        return true;
    }
}
