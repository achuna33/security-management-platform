package com.audit.service;

import com.audit.dto.OwaspTop10ImportResultDto;
import com.audit.model.OwaspTop10;
import com.audit.repository.OwaspTop10Repository;
import org.apache.poi.ss.usermodel.Row;
import org.apache.poi.ss.usermodel.Sheet;
import org.apache.poi.ss.usermodel.Workbook;
import org.apache.poi.ss.usermodel.WorkbookFactory;
import org.apache.poi.xssf.usermodel.XSSFWorkbook;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.mock.web.MockMultipartFile;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class OwaspTop10ServiceTest {

    @Mock
    private OwaspTop10Repository owaspTop10Repository;

    @InjectMocks
    private OwaspTop10Service owaspTop10Service;

    @Test
    void exportXlsx_writesChineseSeverityLabelsMatchingHeaders() throws Exception {
        OwaspTop10 item = new OwaspTop10();
        item.setCategory("注入类");
        item.setName("命令注入");
        item.setSeverity("HIGH");
        item.setDescription("描述");
        item.setRemediation("修复");
        item.setAttackExample("示例");
        when(owaspTop10Repository.findAll()).thenReturn(Collections.singletonList(item));

        byte[] bytes = owaspTop10Service.exportXlsx();

        try (Workbook workbook = WorkbookFactory.create(new ByteArrayInputStream(bytes))) {
            Sheet sheet = workbook.getSheet("OWASP Top 10");
            Row header = sheet.getRow(0);
            assertEquals("类别", header.getCell(0).getStringCellValue());
            assertEquals("名称", header.getCell(1).getStringCellValue());
            assertEquals("严重程度", header.getCell(2).getStringCellValue());
            assertEquals("描述", header.getCell(3).getStringCellValue());
            assertEquals("修复建议", header.getCell(4).getStringCellValue());
            assertEquals("攻击示例", header.getCell(5).getStringCellValue());

            Row data = sheet.getRow(1);
            assertEquals("注入类", data.getCell(0).getStringCellValue());
            assertEquals("命令注入", data.getCell(1).getStringCellValue());
            assertEquals("高", data.getCell(2).getStringCellValue());
        }
    }

    @Test
    void importXlsx_roundTripsExportedFileAndNormalizesSeverity() throws Exception {
        OwaspTop10 existing = new OwaspTop10();
        existing.setId(1L);
        existing.setCategory("注入类");
        existing.setName("命令注入");
        existing.setSeverity("LOW");
        existing.setDescription("旧描述");
        existing.setRemediation("旧修复");
        existing.setAttackExample("旧示例");
        when(owaspTop10Repository.findAll()).thenReturn(Collections.singletonList(existing));

        byte[] xlsx = buildWorkbook(
                new String[]{"注入类", "命令注入", "高", "新描述", "新修复", "新示例"},
                new String[]{"配置类", "安全配置错误", "MEDIUM", "desc", "fix", "attack"}
        );

        OwaspTop10ImportResultDto result = owaspTop10Service.importXlsx(
                new MockMultipartFile("file", "OWASP_Top10.xlsx",
                        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", xlsx));

        assertEquals(2, result.getSuccessCount());
        assertEquals(0, result.getFailedCount());

        @SuppressWarnings("unchecked")
        ArgumentCaptor<Iterable<OwaspTop10>> captor = ArgumentCaptor.forClass(Iterable.class);
        verify(owaspTop10Repository).saveAll(captor.capture());
        List<OwaspTop10> saved = new ArrayList<>();
        for (OwaspTop10 item : captor.getValue()) {
            saved.add(item);
        }
        assertEquals(2, saved.size());

        OwaspTop10 updated = saved.stream().filter(v -> "命令注入".equals(v.getName())).findFirst().orElseThrow();
        assertEquals(1L, updated.getId());
        assertEquals("HIGH", updated.getSeverity());
        assertEquals("新描述", updated.getDescription());

        OwaspTop10 created = saved.stream().filter(v -> "安全配置错误".equals(v.getName())).findFirst().orElseThrow();
        assertEquals("MEDIUM", created.getSeverity());
        assertEquals("配置类", created.getCategory());
    }

    @Test
    void importXlsx_rejectsMissingExportHeaders() throws Exception {
        byte[] xlsx = buildWorkbookWithHeaders(
                new String[]{"名称", "描述"},
                new String[]{"命令注入", "描述"}
        );

        IllegalArgumentException error = assertThrows(IllegalArgumentException.class, () ->
                owaspTop10Service.importXlsx(new MockMultipartFile(
                        "file", "bad.xlsx",
                        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", xlsx)));

        assertTrue(error.getMessage().contains("缺少表头列"));
    }

    @Test
    void importXlsx_recordsInvalidSeverityAsFailedRow() throws Exception {
        when(owaspTop10Repository.findAll()).thenReturn(Collections.emptyList());

        byte[] xlsx = buildWorkbook(
                new String[]{"注入类", "命令注入", "紧急", "描述", "修复", "示例"}
        );

        OwaspTop10ImportResultDto result = owaspTop10Service.importXlsx(
                new MockMultipartFile("file", "OWASP_Top10.xlsx",
                        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", xlsx));

        assertEquals(0, result.getSuccessCount());
        assertEquals(1, result.getFailedCount());
        assertTrue(result.getMessages().get(0).contains("严重程度"));
        verify(owaspTop10Repository, never()).saveAll(any());
    }

    private byte[] buildWorkbook(String[]... rows) throws Exception {
        return buildWorkbookWithHeaders(
                new String[]{"类别", "名称", "严重程度", "描述", "修复建议", "攻击示例"},
                rows
        );
    }

    private byte[] buildWorkbookWithHeaders(String[] headers, String[]... rows) throws Exception {
        try (Workbook workbook = new XSSFWorkbook(); ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            Sheet sheet = workbook.createSheet("OWASP Top 10");
            Row headerRow = sheet.createRow(0);
            for (int i = 0; i < headers.length; i++) {
                headerRow.createCell(i).setCellValue(headers[i]);
            }
            for (int r = 0; r < rows.length; r++) {
                Row row = sheet.createRow(r + 1);
                for (int c = 0; c < rows[r].length; c++) {
                    row.createCell(c).setCellValue(rows[r][c]);
                }
            }
            workbook.write(out);
            return out.toByteArray();
        }
    }
}
