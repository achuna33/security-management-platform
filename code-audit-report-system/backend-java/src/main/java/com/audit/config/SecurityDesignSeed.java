package com.audit.config;

import com.audit.model.SecurityDesign;
import com.audit.repository.SecurityDesignRepository;
import org.apache.poi.ss.usermodel.*;
import org.apache.poi.xssf.usermodel.XSSFWorkbook;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.CommandLineRunner;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Component;

import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;

@Component
public class SecurityDesignSeed implements CommandLineRunner {
    private static final Logger logger = LoggerFactory.getLogger(SecurityDesignSeed.class);
    private static final String EXCEL_RESOURCE = "安全设计表.xlsx";

    @Autowired
    private SecurityDesignRepository securityDesignRepository;

    @Override
    public void run(String... args) {
        if (securityDesignRepository.count() > 0) {
            logger.info("Security Design data already exists, skipping initialization");
            return;
        }

        ClassPathResource resource = new ClassPathResource(EXCEL_RESOURCE);
        if (!resource.exists()) {
            logger.warn("Security design seed skipped: {} not found on classpath", EXCEL_RESOURCE);
            return;
        }

        logger.info("Initializing Security Design data from Excel...");

        try (InputStream inputStream = resource.getInputStream();
             Workbook workbook = new XSSFWorkbook(inputStream)) {
            Sheet sheet = workbook.getSheetAt(0);
            List<SecurityDesign> securityDesigns = new ArrayList<>();

            for (int rowIndex = 1; rowIndex <= sheet.getLastRowNum(); rowIndex++) {
                Row row = sheet.getRow(rowIndex);
                if (row == null) {
                    continue;
                }
                SecurityDesign securityDesign = new SecurityDesign();
                securityDesign.setFirstCategory(getCellValueAsString(row.getCell(0)));
                securityDesign.setSecondCategory(getCellValueAsString(row.getCell(1)));
                securityDesign.setName(getCellValueAsString(row.getCell(2)));
                securityDesign.setRequirementDescription(getCellValueAsString(row.getCell(3)));
                securityDesign.setScenarioDescription(getCellValueAsString(row.getCell(4)));
                securityDesign.setDesignSolution(getCellValueAsString(row.getCell(5)));
                securityDesign.setTestSolution(getCellValueAsString(row.getCell(6)));
                securityDesign.setTestType(getCellValueAsString(row.getCell(7)));
                securityDesigns.add(securityDesign);
            }

            securityDesignRepository.saveAll(securityDesigns);
            logger.info("Successfully initialized {} Security Design entries", securityDesigns.size());
        } catch (Exception e) {
            logger.error("Error reading security design Excel file: {}", e.getMessage(), e);
        }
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
                return String.valueOf(cell.getNumericCellValue());
            case BOOLEAN:
                return String.valueOf(cell.getBooleanCellValue());
            case FORMULA:
                return cell.getCellFormula();
            default:
                return "";
        }
    }
}
