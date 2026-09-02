package com.audit.service;

import com.audit.dto.RequirementDesignTemplateImportResultDto;
import com.audit.model.SecurityDesign;
import com.audit.repository.SecurityDesignRepository;
import org.apache.poi.ss.usermodel.Cell;
import org.apache.poi.ss.usermodel.CellStyle;
import org.apache.poi.ss.usermodel.DateUtil;
import org.apache.poi.ss.usermodel.Font;
import org.apache.poi.ss.usermodel.Row;
import org.apache.poi.ss.usermodel.Sheet;
import org.apache.poi.ss.usermodel.Workbook;
import org.apache.poi.ss.usermodel.WorkbookFactory;
import org.apache.poi.xssf.usermodel.XSSFWorkbook;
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

@Service
public class RequirementDesignTemplateImportExportService {
    private static final int MAX_IMPORT_ROWS = 5000;
    private static final String[] EXPORT_HEADERS = {
            "一级分类", "二级分类", "名称", "需求描述", "场景描述", "设计方案", "测试方案", "测试类型"
    };

    @Autowired
    private SecurityDesignRepository securityDesignRepository;

    public byte[] exportXlsx() throws IOException {
        List<SecurityDesign> designs = securityDesignRepository.findAll();
        try (Workbook workbook = new XSSFWorkbook(); ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            Sheet sheet = workbook.createSheet("需求设计模板");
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
            for (SecurityDesign design : designs) {
                Row row = sheet.createRow(rowIndex++);
                row.createCell(0).setCellValue(value(design.getFirstCategory()));
                row.createCell(1).setCellValue(value(design.getSecondCategory()));
                row.createCell(2).setCellValue(value(design.getName()));
                row.createCell(3).setCellValue(value(design.getRequirementDescription()));
                row.createCell(4).setCellValue(value(design.getScenarioDescription()));
                row.createCell(5).setCellValue(value(design.getDesignSolution()));
                row.createCell(6).setCellValue(value(design.getTestSolution()));
                row.createCell(7).setCellValue(value(design.getTestType()));
            }

            for (int i = 0; i < EXPORT_HEADERS.length; i++) {
                sheet.autoSizeColumn(i);
                sheet.setColumnWidth(i, Math.min(sheet.getColumnWidth(i) + 1024, 20000));
            }

            workbook.write(out);
            return out.toByteArray();
        }
    }

    public RequirementDesignTemplateImportResultDto importXlsx(MultipartFile file) throws IOException {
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
            RequirementDesignTemplateImportResultDto result = new RequirementDesignTemplateImportResultDto();
            Map<String, SecurityDesign> existingByKey = loadExistingDesignsByKey();
            Map<String, SecurityDesign> pendingByKey = new LinkedHashMap<>();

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
                    SecurityDesign incoming = readDesign(row, headerIndexes);
                    String key = key(incoming.getFirstCategory(), incoming.getSecondCategory(), incoming.getName());
                    if (key.isEmpty()) {
                        throw new IllegalArgumentException("一级分类、二级分类、名称不能为空");
                    }

                    SecurityDesign target = existingByKey.get(key);
                    if (target == null) {
                        target = pendingByKey.get(key);
                    }
                    if (target == null) {
                        target = new SecurityDesign();
                    }

                    target.setFirstCategory(incoming.getFirstCategory());
                    target.setSecondCategory(incoming.getSecondCategory());
                    target.setName(incoming.getName());
                    target.setRequirementDescription(incoming.getRequirementDescription());
                    target.setScenarioDescription(incoming.getScenarioDescription());
                    target.setDesignSolution(incoming.getDesignSolution());
                    target.setTestSolution(incoming.getTestSolution());
                    target.setTestType(incoming.getTestType());
                    target.setUpdatedAt(new Date());
                    pendingByKey.put(key, target);
                    existingByKey.put(key, target);
                    result.setSuccessCount(result.getSuccessCount() + 1);
                } catch (Exception e) {
                    result.setFailedCount(result.getFailedCount() + 1);
                    result.addMessage("第 " + excelRowNum + " 行：" + e.getMessage());
                }
            }

            if (result.getSuccessCount() == 0 && result.getFailedCount() == 0) {
                throw new IllegalArgumentException("Excel 文件中没有可导入的数据行");
            }

            if (!pendingByKey.isEmpty()) {
                securityDesignRepository.saveAll(pendingByKey.values());
            }
            return result;
        }
    }

    private Map<String, SecurityDesign> loadExistingDesignsByKey() {
        Map<String, SecurityDesign> designs = new HashMap<>();
        for (SecurityDesign design : securityDesignRepository.findAll()) {
            designs.put(key(design.getFirstCategory(), design.getSecondCategory(), design.getName()), design);
        }
        return designs;
    }

    private SecurityDesign readDesign(Row row, Map<String, Integer> headerIndexes) {
        SecurityDesign design = new SecurityDesign();
        design.setFirstCategory(readByAliases(row, headerIndexes, "一级分类", "类别", "category"));
        design.setSecondCategory(readByAliases(row, headerIndexes, "二级分类", "子类", "subCategory"));
        design.setName(readByAliases(row, headerIndexes, "名称", "安全设计", "securityDesign", "name"));
        design.setRequirementDescription(readByAliases(row, headerIndexes, "需求描述", "详情", "详情描述", "details"));
        design.setScenarioDescription(readByAliases(row, headerIndexes, "场景描述", "应用功能", "applicationFunction"));
        design.setDesignSolution(readByAliases(row, headerIndexes, "设计方案"));
        design.setTestSolution(readByAliases(row, headerIndexes, "测试方案"));
        design.setTestType(readByAliases(row, headerIndexes, "测试类型", "安全等级", "securityLevel"));
        return design;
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

    private String key(String firstCategory, String secondCategory, String name) {
        String first = value(firstCategory);
        String second = value(secondCategory);
        String designName = value(name);
        if (first.isEmpty() || second.isEmpty() || designName.isEmpty()) {
            return "";
        }
        return (first + "\n" + second + "\n" + designName).toLowerCase(Locale.ROOT);
    }

    private String normalizeHeader(String value) {
        return value(value).replaceAll("\\s+", "").toLowerCase(Locale.ROOT);
    }

    private String value(String value) {
        return value == null ? "" : value.trim();
    }
}
