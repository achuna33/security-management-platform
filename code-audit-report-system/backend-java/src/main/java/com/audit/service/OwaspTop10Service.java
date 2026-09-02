package com.audit.service;

import com.audit.model.OwaspTop10;
import com.audit.repository.OwaspTop10Repository;
import org.apache.poi.ss.usermodel.Cell;
import org.apache.poi.ss.usermodel.CellStyle;
import org.apache.poi.ss.usermodel.Font;
import org.apache.poi.ss.usermodel.Row;
import org.apache.poi.ss.usermodel.Sheet;
import org.apache.poi.ss.usermodel.Workbook;
import org.apache.poi.xssf.usermodel.XSSFWorkbook;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.List;
import java.util.Optional;

@Service
public class OwaspTop10Service {
    private static final Logger logger = LoggerFactory.getLogger(OwaspTop10Service.class);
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
                sheet.autoSizeColumn(i);
                sheet.setColumnWidth(i, Math.min(sheet.getColumnWidth(i) + 1024, 20000));
            }

            workbook.write(out);
            return out.toByteArray();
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

    private static String value(String text) {
        return text == null ? "" : text;
    }

    private static String severityLabel(String severity) {
        if (severity == null) {
            return "";
        }
        switch (severity) {
            case "HIGH":
                return "高";
            case "MEDIUM":
                return "中";
            case "LOW":
                return "低";
            default:
                return severity;
        }
    }
}
