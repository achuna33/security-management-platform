package com.audit.service;

import com.audit.model.HostAsset;
import com.audit.repository.HostAssetRepository;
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
import org.mockito.stubbing.Answer;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.transaction.TransactionStatus;
import org.springframework.transaction.support.TransactionTemplate;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class HostAssetServiceTest {

    @Mock
    private HostAssetRepository hostAssetRepository;

    @Mock
    private TransactionTemplate transactionTemplate;

    @InjectMocks
    private HostAssetService hostAssetService;

    @Test
    void buildImportTemplate_containsExpectedHeadersAndGuide() throws Exception {
        byte[] bytes = hostAssetService.buildImportTemplate();

        try (Workbook workbook = WorkbookFactory.create(new ByteArrayInputStream(bytes))) {
            Sheet sheet = workbook.getSheet("主机资产导入");
            Row header = sheet.getRow(0);
            assertEquals("主机名称", header.getCell(0).getStringCellValue());
            assertEquals("主机IP", header.getCell(1).getStringCellValue());
            assertEquals("环境", header.getCell(2).getStringCellValue());
            assertEquals("中心名称", header.getCell(3).getStringCellValue());
            assertEquals("战队名称", header.getCell(4).getStringCellValue());
            assertEquals("系统名称", header.getCell(5).getStringCellValue());
            assertEquals("子系统名称", header.getCell(6).getStringCellValue());
            assertEquals("系统编号", header.getCell(7).getStringCellValue());
            assertEquals("开发支持人员", header.getCell(8).getStringCellValue());

            Sheet guide = workbook.getSheet("填写说明");
            assertEquals("主机名称", guide.getRow(1).getCell(0).getStringCellValue());
            assertEquals("是", guide.getRow(1).getCell(1).getStringCellValue());
            assertEquals("主机IP", guide.getRow(2).getCell(0).getStringCellValue());
            assertEquals("否", guide.getRow(2).getCell(1).getStringCellValue());
            assertTrue(guide.getRow(15).getCell(1).getStringCellValue().contains("主机IP + 子系统名称"));
            assertTrue(guide.getRow(16).getCell(1).getStringCellValue().contains("新增导入"));
            assertTrue(guide.getRow(17).getCell(1).getStringCellValue().contains("覆盖导入"));
            assertTrue(guide.getRow(18).getCell(1).getStringCellValue().contains("容器清单"));
        }
    }

    @Test
    void importAssets_continuesAfterRowFailure() throws Exception {
        stubPerRowTransactions();
        when(hostAssetRepository.findAllByMainIpOrderByIdAsc(any())).thenReturn(Collections.emptyList());

        AtomicInteger saves = new AtomicInteger();
        when(hostAssetRepository.saveAndFlush(any(HostAsset.class))).thenAnswer(invocation -> {
            HostAsset asset = invocation.getArgument(0);
            if ("坏数据".equals(asset.getName())) {
                throw new RuntimeException("simulated db error");
            }
            asset.setId((long) saves.incrementAndGet());
            return asset;
        });

        byte[] xlsx = buildImportWorkbook(
                new String[]{"好主机", "10.0.0.1", "生产", "", "", "", "前台", "", ""},
                new String[]{"坏数据", "10.0.0.2", "生产", "", "", "", "", "", ""},
                new String[]{"另一台", "10.0.0.3", "测试", "", "", "", "", "", ""}
        );

        HostAssetService.HostAssetImportResult result = hostAssetService.importAssets(
                new MockMultipartFile("file", "hosts.xlsx",
                        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", xlsx),
                null);

        assertEquals(2, result.getCreated());
        assertEquals(0, result.getUpdated());
        assertEquals(1, result.getFailed());
        assertEquals(0, result.getSkipped());
        verify(hostAssetRepository, times(3)).saveAndFlush(any(HostAsset.class));
    }

    @Test
    void importAssets_createOnly_skipsExistingIpAndSubsystem() throws Exception {
        stubPerRowTransactions();

        HostAsset existing = new HostAsset();
        existing.setId(9L);
        existing.setName("旧名称");
        existing.setMainIp("10.0.0.8");
        existing.setSubSystemName("前台");

        when(hostAssetRepository.findAllByMainIpOrderByIdAsc("10.0.0.8"))
                .thenReturn(Collections.singletonList(existing));
        when(hostAssetRepository.findAllByMainIpOrderByIdAsc("10.0.0.9"))
                .thenReturn(Collections.emptyList());
        when(hostAssetRepository.saveAndFlush(any(HostAsset.class))).thenAnswer(invocation -> {
            HostAsset asset = invocation.getArgument(0);
            if (asset.getId() == null) {
                asset.setId(100L);
            }
            return asset;
        });

        byte[] xlsx = buildImportWorkbook(
                new String[]{"主机A", "10.0.0.8", "生产", "", "", "核心系统", "前台", "SYS-1", ""},
                new String[]{"主机A", "10.0.0.8", "生产", "", "", "核心系统", "后台", "SYS-1", ""},
                new String[]{"主机B", "10.0.0.9", "测试", "", "", "", "", "", ""}
        );

        HostAssetService.HostAssetImportResult result = hostAssetService.importAssets(
                new MockMultipartFile("file", "hosts.xlsx",
                        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", xlsx),
                null,
                HostAssetService.HostAssetImportMode.CREATE_ONLY);

        assertEquals(2, result.getCreated());
        assertEquals(0, result.getUpdated());
        assertEquals(1, result.getSkipped());
        assertEquals(0, result.getFailed());
        verify(hostAssetRepository, times(2)).saveAndFlush(any(HostAsset.class));
    }

    @Test
    void importAssets_overwrite_updatesExistingIpAndSubsystem() throws Exception {
        stubPerRowTransactions();

        HostAsset existing = new HostAsset();
        existing.setId(9L);
        existing.setName("旧名称");
        existing.setMainIp("10.0.0.8");
        existing.setSubSystemName("前台");
        existing.setEnv("测试");

        when(hostAssetRepository.findAllByMainIpOrderByIdAsc("10.0.0.8"))
                .thenReturn(Collections.singletonList(existing));
        when(hostAssetRepository.saveAndFlush(any(HostAsset.class))).thenAnswer(invocation -> invocation.getArgument(0));

        byte[] xlsx = buildImportWorkbook(
                new String[]{"新名称", "10.0.0.8", "生产", "中心A", "战队A", "核心系统", "前台", "SYS-1", "张三"}
        );

        HostAssetService.HostAssetImportResult result = hostAssetService.importAssets(
                new MockMultipartFile("file", "hosts.xlsx",
                        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", xlsx),
                null,
                HostAssetService.HostAssetImportMode.OVERWRITE);

        assertEquals(0, result.getCreated());
        assertEquals(1, result.getUpdated());
        assertEquals(0, result.getSkipped());

        ArgumentCaptor<HostAsset> captor = ArgumentCaptor.forClass(HostAsset.class);
        verify(hostAssetRepository).saveAndFlush(captor.capture());
        HostAsset saved = captor.getValue();
        assertEquals(9L, saved.getId());
        assertEquals("新名称", saved.getName());
        assertEquals("生产", saved.getEnv());
        assertEquals("张三", saved.getDevelopmentSupportPersonnel());
    }

    @Test
    void importAssets_createOnly_createsWhenNoIpEvenIfNameExists() throws Exception {
        stubPerRowTransactions();
        when(hostAssetRepository.saveAndFlush(any(HostAsset.class))).thenAnswer(invocation -> {
            HostAsset asset = invocation.getArgument(0);
            asset.setId(1L);
            return asset;
        });

        byte[] xlsx = buildImportWorkbook(
                new String[]{"无IP主机", "", "生产", "", "", "", "前台", "", ""}
        );

        HostAssetService.HostAssetImportResult result = hostAssetService.importAssets(
                new MockMultipartFile("file", "hosts.xlsx",
                        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", xlsx),
                null,
                HostAssetService.HostAssetImportMode.CREATE_ONLY);

        assertEquals(1, result.getCreated());
        assertEquals(0, result.getSkipped());
        verify(hostAssetRepository, never()).findAllByMainIpOrderByIdAsc(any());
        verify(hostAssetRepository, times(1)).saveAndFlush(any(HostAsset.class));
    }

    @Test
    void importAssets_acceptsEnglishHeadersFromAssetExport() throws Exception {
        stubPerRowTransactions();
        when(hostAssetRepository.findAllByMainIpOrderByIdAsc(eq("10.2.38.21")))
                .thenReturn(Collections.emptyList());

        AtomicInteger saves = new AtomicInteger();
        when(hostAssetRepository.saveAndFlush(any(HostAsset.class))).thenAnswer(invocation -> {
            HostAsset asset = invocation.getArgument(0);
            asset.setId((long) saves.incrementAndGet());
            return asset;
        });

        byte[] xlsx = buildWorkbookWithHeaders(
                new String[]{
                        "name", "main_ip", "env", "center_name", "team_name",
                        "system_name", "sub_system_name", "system_number", "development_support_personnel"
                },
                new String[]{"开放平台-网关01", "10.2.38.21", "PRE", "研发中心", "支付战队", "开放平台系统", "网关服务", "\\N", "李庭前"},
                new String[]{"开放平台-网关01", "10.2.38.21", "PRE", "研发中心", "支付战队", "开放平台系统", "认证服务", "", "李庭前"}
        );

        HostAssetService.HostAssetImportResult result = hostAssetService.importAssets(
                new MockMultipartFile("file", "vm-subsystem.xlsx",
                        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", xlsx),
                null);

        assertEquals(2, result.getCreated());
        assertEquals(0, result.getFailed());
        verify(hostAssetRepository, times(2)).saveAndFlush(any(HostAsset.class));
    }

  @Test
    void importAssets_acceptsContainerInventoryHeadersAndSplitsIps() throws Exception {
        stubPerRowTransactions();
        when(hostAssetRepository.findAllByMainIpOrderByIdAsc(any())).thenReturn(Collections.emptyList());
        AtomicInteger saves = new AtomicInteger();
        when(hostAssetRepository.saveAndFlush(any(HostAsset.class))).thenAnswer(invocation -> {
            HostAsset asset = invocation.getArgument(0);
            asset.setId((long) saves.incrementAndGet());
            return asset;
        });

        byte[] xlsx = buildWorkbookWithHeaders(
                new String[]{
                        "环境", "中心", "战队", "系统", "子系统", "命名空间",
                        "应用", "服务", "部署", "容器组", "实时IP地址", "CPU"
                },
                new String[]{
                        "fat", "研发中心", "零售小微战队", "富民贷-标准助贷业务系统", "富民贷标准助贷业务系统", "xyd",
                        "pluton-demeter", "pluton-demeter", "pluton-demeter-xumzm",
                        "pluton-demeter-xumzm-6fb6957fdf-ksh4q", "10.18.33.75,10.18.33.76", "1"
                }
        );

        HostAssetService.HostAssetImportResult result = hostAssetService.importAssets(
                new MockMultipartFile("file", "container.xlsx",
                        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", xlsx),
                null,
                HostAssetService.HostAssetImportMode.CREATE_ONLY);

        assertEquals(2, result.getCreated());
        ArgumentCaptor<HostAsset> captor = ArgumentCaptor.forClass(HostAsset.class);
        verify(hostAssetRepository, times(2)).saveAndFlush(captor.capture());
        List<HostAsset> saved = captor.getAllValues();
        assertEquals("pluton-demeter-xumzm-6fb6957fdf-ksh4q", saved.get(0).getName());
        assertEquals("10.18.33.75", saved.get(0).getMainIp());
        assertEquals("10.18.33.76", saved.get(1).getMainIp());
        assertEquals("富民贷-标准助贷业务系统", saved.get(0).getSystemName());
        assertEquals("富民贷标准助贷业务系统", saved.get(0).getSubSystemName());
        assertEquals("零售小微战队", saved.get(0).getTeamName());
        assertEquals("fat", saved.get(0).getEnv());
        assertEquals("xyd", saved.get(0).getNamespaceName());
        assertEquals("pluton-demeter", saved.get(0).getApplication());
        assertEquals("pluton-demeter", saved.get(0).getServiceName());
        assertEquals("pluton-demeter-xumzm", saved.get(0).getDeployment());
        assertEquals("pluton-demeter-xumzm-6fb6957fdf-ksh4q", saved.get(0).getContainerGroup());
        assertEquals("1", saved.get(0).getCpu());
    }

    @Test
    void buildContainerImportTemplate_matchesInventoryHeaders() throws Exception {
        byte[] bytes = hostAssetService.buildContainerImportTemplate();

        try (Workbook workbook = WorkbookFactory.create(new ByteArrayInputStream(bytes))) {
            Sheet sheet = workbook.getSheet("容器清单");
            Row header = sheet.getRow(0);
            assertEquals("环境", header.getCell(0).getStringCellValue());
            assertEquals("中心", header.getCell(1).getStringCellValue());
            assertEquals("战队", header.getCell(2).getStringCellValue());
            assertEquals("系统", header.getCell(3).getStringCellValue());
            assertEquals("子系统", header.getCell(4).getStringCellValue());
            assertEquals("命名空间", header.getCell(5).getStringCellValue());
            assertEquals("应用", header.getCell(6).getStringCellValue());
            assertEquals("服务", header.getCell(7).getStringCellValue());
            assertEquals("部署", header.getCell(8).getStringCellValue());
            assertEquals("容器组", header.getCell(9).getStringCellValue());
            assertEquals("实时IP地址", header.getCell(10).getStringCellValue());
            assertEquals("CPU", header.getCell(11).getStringCellValue());
            assertEquals("内存", header.getCell(12).getStringCellValue());
            assertEquals("镜像", header.getCell(13).getStringCellValue());
            assertEquals("创建时间", header.getCell(14).getStringCellValue());
        }
    }

    private void stubPerRowTransactions() {
        doAnswer((Answer<Void>) invocation -> {
            Consumer<TransactionStatus> callback = invocation.getArgument(0);
            callback.accept(mock(TransactionStatus.class));
            return null;
        }).when(transactionTemplate).executeWithoutResult(any());
    }

    private static byte[] buildImportWorkbook(String[]... dataRows) throws Exception {
        return buildWorkbookWithHeaders(new String[]{
                "主机名称", "主机IP", "环境", "中心名称", "战队名称",
                "系统名称", "子系统名称", "系统编号", "开发支持人员"
        }, dataRows);
    }

    private static byte[] buildWorkbookWithHeaders(String[] headers, String[]... dataRows) throws Exception {
        try (Workbook workbook = new XSSFWorkbook(); ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            Sheet sheet = workbook.createSheet("主机资产导入");
            Row header = sheet.createRow(0);
            for (int i = 0; i < headers.length; i++) {
                header.createCell(i).setCellValue(headers[i]);
            }
            for (int r = 0; r < dataRows.length; r++) {
                Row row = sheet.createRow(r + 1);
                for (int c = 0; c < dataRows[r].length; c++) {
                    row.createCell(c).setCellValue(dataRows[r][c]);
                }
            }
            workbook.write(out);
            return out.toByteArray();
        }
    }
}
