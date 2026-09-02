package com.audit.service;

import com.audit.dto.DataClassificationKnowledgeDto;
import org.apache.poi.ss.usermodel.Cell;
import org.apache.poi.ss.usermodel.DataFormatter;
import org.apache.poi.ss.usermodel.Row;
import org.apache.poi.ss.usermodel.Sheet;
import org.apache.poi.ss.usermodel.Workbook;
import org.apache.poi.ss.usermodel.WorkbookFactory;
import org.apache.poi.ss.util.CellRangeAddress;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

@Service
public class DataClassificationKnowledgeService {
    private static final String EXCEL_RESOURCE = "data-classification-level.xlsx";
    private static final int DATA_START_ROW_INDEX = 4;
    private static final int COLUMN_COUNT = 9;

    private volatile List<DataClassificationKnowledgeDto> cachedEntries;

    public List<DataClassificationKnowledgeDto> getEntries() throws IOException {
        List<DataClassificationKnowledgeDto> entries = cachedEntries;
        if (entries != null) {
            return entries;
        }

        synchronized (this) {
            if (cachedEntries == null) {
                cachedEntries = Collections.unmodifiableList(loadEntries());
            }
            return cachedEntries;
        }
    }

    private List<DataClassificationKnowledgeDto> loadEntries() throws IOException {
        ClassPathResource resource = new ClassPathResource(EXCEL_RESOURCE);
        if (!resource.exists()) {
            throw new IOException("Data classification knowledge resource not found: " + EXCEL_RESOURCE);
        }

        try (InputStream inputStream = resource.getInputStream();
             Workbook workbook = WorkbookFactory.create(inputStream)) {
            if (workbook.getNumberOfSheets() == 0) {
                return Collections.emptyList();
            }

            Sheet sheet = workbook.getSheetAt(0);
            DataFormatter formatter = new DataFormatter(Locale.CHINA);
            List<DataClassificationKnowledgeDto> entries = new ArrayList<>();

            for (int rowIndex = DATA_START_ROW_INDEX; rowIndex <= sheet.getLastRowNum(); rowIndex++) {
                String[] values = readRowValues(sheet, rowIndex, formatter);
                if (isBlank(values)) {
                    continue;
                }
                entries.add(new DataClassificationKnowledgeDto(
                        rowIndex + 1,
                        values[0],
                        values[1],
                        values[2],
                        values[3],
                        values[4],
                        values[5],
                        values[6],
                        values[7],
                        values[8]
                ));
            }

            return entries;
        }
    }

    private String[] readRowValues(Sheet sheet, int rowIndex, DataFormatter formatter) {
        String[] values = new String[COLUMN_COUNT];
        for (int columnIndex = 0; columnIndex < COLUMN_COUNT; columnIndex++) {
            values[columnIndex] = readMergedAwareValue(sheet, rowIndex, columnIndex, formatter);
        }
        return values;
    }

    private String readMergedAwareValue(Sheet sheet, int rowIndex, int columnIndex, DataFormatter formatter) {
        Row row = sheet.getRow(rowIndex);
        String value = formatCell(row == null ? null : row.getCell(columnIndex), formatter);
        if (!value.isEmpty()) {
            return value;
        }

        for (int i = 0; i < sheet.getNumMergedRegions(); i++) {
            CellRangeAddress range = sheet.getMergedRegion(i);
            if (!range.isInRange(rowIndex, columnIndex)) {
                continue;
            }
            Row firstRow = sheet.getRow(range.getFirstRow());
            return formatCell(firstRow == null ? null : firstRow.getCell(range.getFirstColumn()), formatter);
        }

        return "";
    }

    private String formatCell(Cell cell, DataFormatter formatter) {
        if (cell == null) {
            return "";
        }
        return formatter.formatCellValue(cell).trim();
    }

    private boolean isBlank(String[] values) {
        for (String value : values) {
            if (value != null && !value.trim().isEmpty()) {
                return false;
            }
        }
        return true;
    }
}
