package com.audit.service;

import com.audit.model.BusinessLine;
import com.audit.model.User;
import com.audit.repository.FileRepository;
import com.audit.repository.ProjectRepository;
import com.audit.repository.ReportRepository;
import com.audit.repository.RequirementRepository;
import com.audit.repository.RequirementReviewRepository;
import com.audit.repository.SystemRepository;
import com.audit.repository.UserRepository;
import com.audit.repository.UserBusinessLineOverrideRepository;
import com.audit.repository.VulnerabilityRepository;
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
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class SystemServiceTest {

    @Mock
    private SystemRepository systemRepository;
    @Mock
    private BusinessLineAccessService businessLineAccessService;
    @Mock
    private BusinessLineService businessLineService;
    @Mock
    private UserBusinessLineOverrideRepository userBusinessLineOverrideRepository;
    @Mock
    private UserRepository userRepository;
    @Mock
    private VulnerabilityRepository vulnerabilityRepository;
    @Mock
    private RequirementRepository requirementRepository;
    @Mock
    private RequirementReviewRepository requirementReviewRepository;
    @Mock
    private FileRepository fileRepository;
    @Mock
    private ProjectRepository projectRepository;
    @Mock
    private ReportRepository reportRepository;

    @InjectMocks
    private SystemService systemService;

    @Test
    void buildImportTemplate_marksOptionalFields() throws Exception {
        byte[] bytes = systemService.buildImportTemplate();

        try (Workbook workbook = WorkbookFactory.create(new ByteArrayInputStream(bytes))) {
            Sheet guide = workbook.getSheet("填写说明");
            Row systemOwnerRow = guide.getRow(3);
            Row testInfoRow = guide.getRow(6);
            Row ownerAccountRow = guide.getRow(8);

            assertEquals("系统负责人", systemOwnerRow.getCell(0).getStringCellValue());
            assertEquals("否", systemOwnerRow.getCell(1).getStringCellValue());
            assertTrue(systemOwnerRow.getCell(2).getStringCellValue().contains("可留空"));
            assertEquals("测试信息", testInfoRow.getCell(0).getStringCellValue());
            assertEquals("否", testInfoRow.getCell(1).getStringCellValue());
            assertTrue(testInfoRow.getCell(2).getStringCellValue().contains("可留空"));
            assertEquals("系统负责人账号", ownerAccountRow.getCell(0).getStringCellValue());
            assertTrue(ownerAccountRow.getCell(2).getStringCellValue().contains("已启用用户"));
            assertTrue(guide.getRow(14).getCell(1).getStringCellValue().contains("系统负责人"));
            assertTrue(guide.getRow(14).getCell(1).getStringCellValue().contains("测试信息可留空"));
            assertTrue(guide.getRow(15).getCell(1).getStringCellValue().contains("新增导入"));
            assertTrue(guide.getRow(16).getCell(1).getStringCellValue().contains("覆盖导入"));
        }
    }

    @Test
    void importSystems_bindsOwnerAccountFromUsernameColumn() throws Exception {
        BusinessLine businessLine = new BusinessLine();
        businessLine.setId(10L);
        businessLine.setName("核心战队");

        User owner = new User();
        owner.setId(88L);
        owner.setUsername("zhangsan");
        owner.setStatus(User.UserStatus.active);

        when(businessLineService.existsByName("核心战队")).thenReturn(true);
        when(businessLineService.findOrCreateEnabledByName("核心战队")).thenReturn(businessLine);
        when(userRepository.findByUsername("zhangsan")).thenReturn(Optional.of(owner));
        when(userRepository.findById(88L)).thenReturn(Optional.of(owner));
        when(systemRepository.findFirstBySystemNameAndSystemAbbreviationOrderByIdAsc("核心交易系统", "核心交易"))
                .thenReturn(Optional.empty());
        when(systemRepository.save(any(com.audit.model.System.class))).thenAnswer(invocation -> invocation.getArgument(0));

        MockMultipartFile file = new MockMultipartFile(
                "file",
                "systems.xlsx",
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                buildWorkbookWithOwnerAccount("核心交易系统", "核心交易", "zhangsan"));

        systemService.importSystems(file, new User());

        ArgumentCaptor<com.audit.model.System> captor = ArgumentCaptor.forClass(com.audit.model.System.class);
        verify(systemRepository).save(captor.capture());
        com.audit.model.System saved = captor.getValue();
        assertEquals(88L, saved.getSystemOwnerUserId());
        assertEquals("zhangsan", saved.getSystemOwner());
    }

    @Test
    void importSystems_allowsBlankSystemOwnerAndTestInfo() throws Exception {
        BusinessLine businessLine = new BusinessLine();
        businessLine.setId(10L);
        businessLine.setName("核心战队");

        when(businessLineService.existsByName("核心战队")).thenReturn(true);
        when(businessLineService.findOrCreateEnabledByName("核心战队")).thenReturn(businessLine);
        when(systemRepository.findFirstBySystemNameAndSystemAbbreviationOrderByIdAsc("核心交易系统", "核心交易"))
                .thenReturn(Optional.empty());
        when(systemRepository.save(any(com.audit.model.System.class))).thenAnswer(invocation -> invocation.getArgument(0));

        MockMultipartFile file = new MockMultipartFile(
                "file",
                "systems.xlsx",
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                buildWorkbookWithBlankSystemOwnerAndTestInfo());

        systemService.importSystems(file, new User());

        ArgumentCaptor<com.audit.model.System> captor = ArgumentCaptor.forClass(com.audit.model.System.class);
        verify(systemRepository).save(captor.capture());
        com.audit.model.System saved = captor.getValue();
        assertEquals("核心交易系统", saved.getSystemName());
        assertEquals("", saved.getSystemOwner());
        assertEquals("", saved.getTestInfo());
        assertEquals(Boolean.FALSE, saved.getInternetFacing());
    }

    @Test
    void importSystems_createOnlySkipsExistingSystem() throws Exception {
        com.audit.model.System existing = new com.audit.model.System();
        existing.setId(99L);
        existing.setSystemName("核心交易系统");

        when(systemRepository.findFirstBySystemNameAndSystemAbbreviationOrderByIdAsc("核心交易系统", "核心交易"))
                .thenReturn(Optional.of(existing));

        MockMultipartFile file = new MockMultipartFile(
                "file",
                "systems.xlsx",
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                buildWorkbookWithBlankSystemOwnerAndTestInfo());

        SystemService.SystemImportResult result = systemService.importSystems(file, new User());

        assertEquals(0, result.getCreated());
        assertEquals(0, result.getUpdated());
        assertEquals(1, result.getSkipped());
        assertEquals(0, result.getFailed());
        verify(systemRepository, never()).save(any(com.audit.model.System.class));
    }

    @Test
    void importSystems_createOnlyCreatesDifferentSubsystemUnderSameSystemName() throws Exception {
        BusinessLine businessLine = new BusinessLine();
        businessLine.setId(10L);
        businessLine.setName("核心战队");

        when(businessLineService.existsByName("核心战队")).thenReturn(true);
        when(businessLineService.findOrCreateEnabledByName("核心战队")).thenReturn(businessLine);
        when(systemRepository.findFirstBySystemNameAndSystemAbbreviationOrderByIdAsc("核心交易系统", "移动交易"))
                .thenReturn(Optional.empty());
        when(systemRepository.save(any(com.audit.model.System.class))).thenAnswer(invocation -> invocation.getArgument(0));

        MockMultipartFile file = new MockMultipartFile(
                "file",
                "systems.xlsx",
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                buildWorkbook("核心交易系统", "移动交易"));

        SystemService.SystemImportResult result = systemService.importSystems(file, new User());

        assertEquals(1, result.getCreated());
        assertEquals(0, result.getUpdated());
        assertEquals(0, result.getSkipped());
        assertEquals(0, result.getFailed());
        ArgumentCaptor<com.audit.model.System> captor = ArgumentCaptor.forClass(com.audit.model.System.class);
        verify(systemRepository).save(captor.capture());
        assertEquals("核心交易系统", captor.getValue().getSystemName());
        assertEquals("移动交易", captor.getValue().getSystemAbbreviation());
    }

    @Test
    void importSystems_overwriteUpdatesExistingSystem() throws Exception {
        BusinessLine businessLine = new BusinessLine();
        businessLine.setId(10L);
        businessLine.setName("核心战队");

        com.audit.model.System existing = new com.audit.model.System();
        existing.setId(99L);
        existing.setSystemName("核心交易系统");
        existing.setSystemAbbreviation("旧简称");
        existing.setSystemOwner("旧负责人");
        existing.setBusinessLine("旧战队");
        existing.setRepositoryUrl("https://git.example.com/old");
        existing.setTestInfo("旧测试信息");
        existing.setInternetFacing(Boolean.TRUE);

        when(businessLineService.existsByName("核心战队")).thenReturn(true);
        when(businessLineService.findOrCreateEnabledByName("核心战队")).thenReturn(businessLine);
        when(systemRepository.findFirstBySystemNameAndSystemAbbreviationOrderByIdAsc("核心交易系统", "核心交易"))
                .thenReturn(Optional.of(existing));
        when(systemRepository.save(any(com.audit.model.System.class))).thenAnswer(invocation -> invocation.getArgument(0));

        MockMultipartFile file = new MockMultipartFile(
                "file",
                "systems.xlsx",
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                buildWorkbookWithBlankSystemOwnerAndTestInfo());

        SystemService.SystemImportResult result = systemService.importSystems(
                file, new User(), SystemService.SystemImportMode.OVERWRITE);

        ArgumentCaptor<com.audit.model.System> captor = ArgumentCaptor.forClass(com.audit.model.System.class);
        verify(systemRepository).save(captor.capture());
        com.audit.model.System saved = captor.getValue();
        assertEquals(0, result.getCreated());
        assertEquals(1, result.getUpdated());
        assertEquals(0, result.getSkipped());
        assertEquals(0, result.getFailed());
        assertEquals(99L, saved.getId());
        assertEquals("核心交易", saved.getSystemAbbreviation());
        assertEquals("", saved.getSystemOwner());
        assertEquals("核心战队", saved.getBusinessLine());
        assertEquals(10L, saved.getBusinessLineId());
        assertNull(saved.getRepositoryUrl());
        assertEquals("", saved.getTestInfo());
        assertEquals(Boolean.FALSE, saved.getInternetFacing());
    }

    private byte[] buildWorkbookWithBlankSystemOwnerAndTestInfo() throws Exception {
        return buildWorkbook("核心交易系统", "核心交易");
    }

    private byte[] buildWorkbook(String systemName, String subsystemName) throws Exception {
        try (Workbook workbook = new XSSFWorkbook(); ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            Sheet sheet = workbook.createSheet("系统导入");
            Row header = sheet.createRow(0);
            String[] headers = {"系统名称", "子系统名称", "系统负责人", "战队名称", "源码仓库地址", "测试信息", "是否面向互联网", "系统负责人账号"};
            for (int i = 0; i < headers.length; i++) {
                header.createCell(i).setCellValue(headers[i]);
            }

            Row row = sheet.createRow(1);
            row.createCell(0).setCellValue(systemName);
            row.createCell(1).setCellValue(subsystemName);
            row.createCell(2).setCellValue("");
            row.createCell(3).setCellValue("核心战队");
            row.createCell(4).setCellValue("");
            row.createCell(5).setCellValue("");
            row.createCell(6).setCellValue("否");
            row.createCell(7).setCellValue("");

            workbook.write(out);
            return out.toByteArray();
        }
    }

    private byte[] buildWorkbookWithOwnerAccount(String systemName, String subsystemName, String ownerUsername) throws Exception {
        try (Workbook workbook = new XSSFWorkbook(); ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            Sheet sheet = workbook.createSheet("系统导入");
            Row header = sheet.createRow(0);
            String[] headers = {"系统名称", "子系统名称", "系统负责人", "战队名称", "源码仓库地址", "测试信息", "是否面向互联网", "系统负责人账号"};
            for (int i = 0; i < headers.length; i++) {
                header.createCell(i).setCellValue(headers[i]);
            }

            Row row = sheet.createRow(1);
            row.createCell(0).setCellValue(systemName);
            row.createCell(1).setCellValue(subsystemName);
            row.createCell(2).setCellValue("");
            row.createCell(3).setCellValue("核心战队");
            row.createCell(4).setCellValue("");
            row.createCell(5).setCellValue("");
            row.createCell(6).setCellValue("否");
            row.createCell(7).setCellValue(ownerUsername);

            workbook.write(out);
            return out.toByteArray();
        }
    }
}
