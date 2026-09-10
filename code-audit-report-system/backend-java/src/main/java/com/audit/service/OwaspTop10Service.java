package com.audit.service;

import com.audit.dto.OwaspTop10ImportResultDto;
import com.audit.model.OwaspTop10;
import com.audit.repository.OwaspTop10Repository;
import org.apache.poi.ss.usermodel.Cell;
import org.apache.poi.ss.usermodel.CellStyle;
import org.apache.poi.ss.usermodel.DateUtil;
import org.apache.poi.ss.usermodel.Font;
import org.apache.poi.ss.usermodel.Row;
import org.apache.poi.ss.usermodel.Sheet;
import org.apache.poi.ss.usermodel.Workbook;
import org.apache.poi.ss.usermodel.WorkbookFactory;
import org.apache.poi.xssf.usermodel.XSSFWorkbook;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Date;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

@Service
public class OwaspTop10Service {
    private static final Logger logger = LoggerFactory.getLogger(OwaspTop10Service.class);
    private static final int MAX_IMPORT_ROWS = 5000;
    private static final String[] EXPORT_HEADERS = {
            "类别", "名称", "严重程度", "描述", "修复建议", "攻击示例"
    };

    @Autowired
    private OwaspTop10Repository owaspTop10Repository;

    // 获取所有OWASP Top 10漏洞
    public List<OwaspTop10> getAllVulnerabilities() {
        logger.debug("Fetching all OWASP Top 10 vulnerabilities");
        return owaspTop10Repository.findAll();
    }

    // 根据ID获取漏洞
    public Optional<OwaspTop10> getVulnerabilityById(Long id) {
        logger.debug("Finding vulnerability by ID: {}", id);
        return owaspTop10Repository.findById(id);
    }

    // 根据类别获取漏洞（如A1, A2等）
    public Optional<OwaspTop10> getVulnerabilityByCategory(String category) {
        logger.debug("Finding vulnerability by category: {}", category);
        return owaspTop10Repository.findByCategory(category);
    }

    // 根据名称获取漏洞
    public Optional<OwaspTop10> getVulnerabilityByName(String name) {
        logger.debug("Finding vulnerability by name: {}", name);
        return owaspTop10Repository.findByName(name);
    }

    // 根据严重程度获取漏洞
    public List<OwaspTop10> getVulnerabilitiesBySeverity(String severity) {
        logger.debug("Finding vulnerabilities by severity: {}", severity);
        return owaspTop10Repository.findBySeverity(severity);
    }

    public byte[] exportXlsx() throws IOException {
        List<OwaspTop10> vulnerabilities = owaspTop10Repository.findAll();
        try (Workbook workbook = new XSSFWorkbook(); ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            Sheet sheet = workbook.createSheet("OWASP Top 10");
            CellStyle headerStyle = workbook.createCellStyle();
            Font headerFont = workbook.createFont();
            headerFont.setBold(true);
            headerStyle.setFont(headerFont);

            Row headerRow = sheet.createRow(0);
            for (int i = 0; i < EXPORT_HEADERS.length; i++) {
                Cell cell = headerRow.createCell(i);
                cell.setCellValue(EXPORT_HEADERS[i]);
                cell.setCellStyle(headerStyle);
            }

            int rowIndex = 1;
            for (OwaspTop10 item : vulnerabilities) {
                Row row = sheet.createRow(rowIndex++);
                row.createCell(0).setCellValue(value(item.getCategory()));
                row.createCell(1).setCellValue(value(item.getName()));
                row.createCell(2).setCellValue(severityLabel(item.getSeverity()));
                row.createCell(3).setCellValue(value(item.getDescription()));
                row.createCell(4).setCellValue(value(item.getRemediation()));
                row.createCell(5).setCellValue(value(item.getAttackExample()));
            }

            for (int i = 0; i < EXPORT_HEADERS.length; i++) {
                // 固定列宽，避免 headless/CI 环境 autoSizeColumn 触发原生字体崩溃
                sheet.setColumnWidth(i, i <= 2 ? 5000 : 12000);
            }

            workbook.write(out);
            return out.toByteArray();
        }
    }

    public OwaspTop10ImportResultDto importXlsx(MultipartFile file) throws IOException {
        if (file == null || file.isEmpty()) {
            throw new IllegalArgumentException("导入文件不能为空");
        }

        try (InputStream inputStream = file.getInputStream(); Workbook workbook = WorkbookFactory.create(inputStream)) {
            if (workbook.getNumberOfSheets() == 0) {
                throw new IllegalArgumentException("Excel 文件中没有工作表");
            }

            Sheet sheet = workbook.getSheetAt(0);
            Row headerRow = sheet.getRow(0);
            if (headerRow == null) {
                throw new IllegalArgumentException("Excel 文件缺少表头行");
            }

            Map<String, Integer> headerIndexes = readHeaderIndexes(headerRow);
            requireHeaders(headerIndexes, "类别", "名称", "严重程度", "描述", "修复建议", "攻击示例");

            OwaspTop10ImportResultDto result = new OwaspTop10ImportResultDto();
            Map<String, OwaspTop10> existingByName = loadExistingByName();
            Map<String, OwaspTop10> pendingByName = new LinkedHashMap<>();

            int importedRows = 0;
            for (int rowIndex = 1; rowIndex <= sheet.getLastRowNum(); rowIndex++) {
                Row row = sheet.getRow(rowIndex);
                int excelRowNum = rowIndex + 1;
                if (row == null || isBlankRow(row)) {
                    result.setSkippedCount(result.getSkippedCount() + 1);
                    continue;
                }
                importedRows++;
                if (importedRows > MAX_IMPORT_ROWS) {
                    throw new IllegalArgumentException("单次导入不能超过 " + MAX_IMPORT_ROWS + " 条");
                }

                try {
                    OwaspTop10 incoming = readVulnerability(row, headerIndexes);
                    String nameKey = normalizeKey(incoming.getName());
                    if (nameKey.isEmpty()) {
                        throw new IllegalArgumentException("名称不能为空");
                    }
                    if (value(incoming.getCategory()).isEmpty()) {
                        throw new IllegalArgumentException("类别不能为空");
                    }
                    if (value(incoming.getSeverity()).isEmpty()) {
                        throw new IllegalArgumentException("严重程度不能为空或不合法");
                    }
                    if (value(incoming.getDescription()).isEmpty()) {
                        throw new IllegalArgumentException("描述不能为空");
                    }
                    if (value(incoming.getRemediation()).isEmpty()) {
                        throw new IllegalArgumentException("修复建议不能为空");
                    }
                    if (value(incoming.getAttackExample()).isEmpty()) {
                        throw new IllegalArgumentException("攻击示例不能为空");
                    }

                    OwaspTop10 target = existingByName.get(nameKey);
                    if (target == null) {
                        target = pendingByName.get(nameKey);
                    }
                    if (target == null) {
                        target = new OwaspTop10();
                        target.setCreatedAt(new Date());
                    }

                    target.setCategory(incoming.getCategory());
                    target.setName(incoming.getName().trim());
                    target.setSeverity(incoming.getSeverity());
                    target.setDescription(incoming.getDescription());
                    target.setRemediation(incoming.getRemediation());
                    target.setAttackExample(incoming.getAttackExample());
                    target.setUpdatedAt(new Date());
                    pendingByName.put(nameKey, target);
                    existingByName.put(nameKey, target);
                    result.setSuccessCount(result.getSuccessCount() + 1);
                } catch (Exception e) {
                    result.setFailedCount(result.getFailedCount() + 1);
                    result.addMessage("第 " + excelRowNum + " 行：" + e.getMessage());
                }
            }

            if (result.getSuccessCount() == 0 && result.getFailedCount() == 0) {
                throw new IllegalArgumentException("Excel 文件中没有可导入的数据行");
            }

            if (!pendingByName.isEmpty()) {
                owaspTop10Repository.saveAll(pendingByName.values());
            }
            return result;
        }
    }

    // 创建漏洞
    public OwaspTop10 createVulnerability(OwaspTop10 vulnerability) {
        logger.info("Creating new vulnerability: {}", vulnerability.getName());
        return owaspTop10Repository.save(vulnerability);
    }

    // 更新漏洞
    public Optional<OwaspTop10> updateVulnerability(Long id, OwaspTop10 vulnerabilityDetails) {
        logger.info("Updating vulnerability with ID: {}", id);
        return owaspTop10Repository.findById(id)
                .map(vulnerability -> {
                    // 更新漏洞字段
                    vulnerability.setCategory(vulnerabilityDetails.getCategory());
                    vulnerability.setName(vulnerabilityDetails.getName());
                    vulnerability.setDescription(vulnerabilityDetails.getDescription());
                    vulnerability.setSeverity(vulnerabilityDetails.getSeverity());
                    vulnerability.setRemediation(vulnerabilityDetails.getRemediation());
                    vulnerability.setAttackExample(vulnerabilityDetails.getAttackExample());
                    return owaspTop10Repository.save(vulnerability);
                });
    }

    // 删除漏洞
    public boolean deleteVulnerability(Long id) {
        logger.info("Deleting vulnerability with ID: {}", id);
        return owaspTop10Repository.findById(id)
                .map(vulnerability -> {
                    owaspTop10Repository.delete(vulnerability);
                    return true;
                })
                .orElse(false);
    }

    private Map<String, OwaspTop10> loadExistingByName() {
        Map<String, OwaspTop10> byName = new HashMap<>();
        for (OwaspTop10 item : owaspTop10Repository.findAll()) {
            String key = normalizeKey(item.getName());
            if (!key.isEmpty()) {
                byName.put(key, item);
            }
        }
        return byName;
    }

    private OwaspTop10 readVulnerability(Row row, Map<String, Integer> headerIndexes) {
        OwaspTop10 item = new OwaspTop10();
        item.setCategory(readByAliases(row, headerIndexes, "类别", "category"));
        item.setName(readByAliases(row, headerIndexes, "名称", "name"));
        item.setSeverity(normalizeSeverity(readByAliases(row, headerIndexes, "严重程度", "severity")));
        item.setDescription(readByAliases(row, headerIndexes, "描述", "description"));
        item.setRemediation(readByAliases(row, headerIndexes, "修复建议", "remediation"));
        item.setAttackExample(readByAliases(row, headerIndexes, "攻击示例", "attackExample", "attackexample"));
        return item;
    }

    private void requireHeaders(Map<String, Integer> headerIndexes, String... headers) {
        for (String header : headers) {
            if (!headerIndexes.containsKey(normalizeHeader(header))) {
                throw new IllegalArgumentException("缺少表头列：" + header + "（需与导出文件列一致）");
            }
        }
    }

    private String readByAliases(Row row, Map<String, Integer> headerIndexes, String... aliases) {
        for (String alias : aliases) {
            Integer index = headerIndexes.get(normalizeHeader(alias));
            if (index != null) {
                return getCellValueAsString(row.getCell(index));
            }
        }
        return "";
    }

    private Map<String, Integer> readHeaderIndexes(Row headerRow) {
        Map<String, Integer> indexes = new HashMap<>();
        for (int i = 0; i < headerRow.getLastCellNum(); i++) {
            String header = normalizeHeader(getCellValueAsString(headerRow.getCell(i)));
            if (!header.isEmpty()) {
                indexes.put(header, i);
            }
        }
        return indexes;
    }

    private boolean isBlankRow(Row row) {
        for (int i = 0; i < EXPORT_HEADERS.length; i++) {
            if (!getCellValueAsString(row.getCell(i)).isEmpty()) {
                return false;
            }
        }
        return true;
    }

    private String getCellValueAsString(Cell cell) {
        if (cell == null) {
            return "";
        }
        switch (cell.getCellType()) {
            case STRING:
                return cell.getStringCellValue().trim();
            case NUMERIC:
                if (DateUtil.isCellDateFormatted(cell)) {
                    return cell.getDateCellValue().toString();
                }
                double numericValue = cell.getNumericCellValue();
                if (numericValue == Math.rint(numericValue)) {
                    return String.valueOf((long) numericValue);
                }
                return String.valueOf(numericValue);
            case BOOLEAN:
                return String.valueOf(cell.getBooleanCellValue());
            case FORMULA:
                try {
                    return cell.getStringCellValue().trim();
                } catch (IllegalStateException e) {
                    return cell.getCellFormula();
                }
            default:
                return "";
        }
    }

    private static String normalizeSeverity(String severity) {
        String raw = value(severity);
        if (raw.isEmpty()) {
            return "";
        }
        String normalized = raw.toUpperCase(Locale.ROOT);
        switch (normalized) {
            case "高":
            case "HIGH":
                return "HIGH";
            case "中":
            case "MEDIUM":
                return "MEDIUM";
            case "低":
            case "LOW":
                return "LOW";
            default:
                throw new IllegalArgumentException("严重程度不合法：" + severity + "（仅支持 高/中/低 或 HIGH/MEDIUM/LOW）");
        }
    }

    private static String severityLabel(String severity) {
        if (severity == null) {
            return "";
        }
        switch (severity) {
            case "HIGH":
            case "高":
                return "高";
            case "MEDIUM":
            case "中":
                return "中";
            case "LOW":
            case "低":
                return "低";
            default:
                return severity;
        }
    }

    private static String normalizeHeader(String value) {
        return value(value).replaceAll("\\s+", "").toLowerCase(Locale.ROOT);
    }

    private static String normalizeKey(String name) {
        return value(name).toLowerCase(Locale.ROOT);
    }

    private static String value(String text) {
        return text == null ? "" : text.trim();
    }
}
