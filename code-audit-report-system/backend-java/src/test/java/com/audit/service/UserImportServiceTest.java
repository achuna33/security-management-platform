package com.audit.service;

import com.audit.dto.UserImportResultDto;
import com.audit.model.BusinessLine;
import com.audit.model.User;
import com.audit.util.RoleConstants;
import org.apache.poi.ss.usermodel.Row;
import org.apache.poi.ss.usermodel.Sheet;
import org.apache.poi.ss.usermodel.Workbook;
import org.apache.poi.xssf.usermodel.XSSFWorkbook;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.mock.web.MockMultipartFile;

import java.io.ByteArrayOutputStream;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class UserImportServiceTest {

    @Mock
    private UserService userService;
    @Mock
    private UserBusinessLineService userBusinessLineService;
    @Mock
    private BusinessLineService businessLineService;
    @Mock
    private RoleService roleService;

    @InjectMocks
    private UserImportService userImportService;

    @Test
    void importXlsxCreatesMissingBusinessLinesBeforeAssigningUser() throws Exception {
        BusinessLine newLine = new BusinessLine();
        newLine.setId(1L);
        newLine.setName("新战队");
        BusinessLine existingLine = new BusinessLine();
        existingLine.setId(2L);
        existingLine.setName("核心战队");

        User savedUser = new User();
        savedUser.setId(10L);
        savedUser.setUsername("lisi");

        when(businessLineService.findOrCreateEnabledByName("新战队")).thenReturn(newLine);
        when(businessLineService.findOrCreateEnabledByName("核心战队")).thenReturn(existingLine);
        when(userService.createManagedUser(any(User.class))).thenReturn(savedUser);

        MockMultipartFile file = new MockMultipartFile(
                "file",
                "users.xlsx",
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                buildWorkbook());

        UserImportResultDto result = userImportService.importXlsx(file);

        assertEquals(1, result.getSuccessCount());
        assertEquals(0, result.getFailedCount());
        verify(userService).createManagedUser(any(User.class));
        verify(userBusinessLineService).replaceUserBusinessLines(
                10L, Arrays.asList("新战队", "核心战队"));
    }

    private byte[] buildWorkbook() throws Exception {
        try (Workbook workbook = new XSSFWorkbook(); ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            Sheet sheet = workbook.createSheet("用户导入");
            Row header = sheet.createRow(0);
            List<String> headers = Arrays.asList("用户名", "工号", "邮箱", "密码", "角色", "战队");
            for (int i = 0; i < headers.size(); i++) {
                header.createCell(i).setCellValue(headers.get(i));
            }

            Row row = sheet.createRow(1);
            row.createCell(0).setCellValue("lisi");
            row.createCell(1).setCellValue("A0002");
            row.createCell(2).setCellValue("lisi@example.com");
            row.createCell(3).setCellValue("123456");
            row.createCell(4).setCellValue(RoleConstants.DEVELOPER);
            row.createCell(5).setCellValue("新战队，核心战队");

            workbook.write(out);
            return out.toByteArray();
        }
    }
}
