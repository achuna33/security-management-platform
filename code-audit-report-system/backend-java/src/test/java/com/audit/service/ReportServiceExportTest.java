package com.audit.service;

import com.audit.dto.VulnerabilityImportItemDto;
import com.audit.dto.VulnerabilityImportRequestDto;
import com.audit.model.OwaspTop10;
import com.audit.model.Vulnerability;
import com.audit.repository.OwaspTop10Repository;
import com.audit.repository.ReportRepository;
import com.audit.repository.VulnerabilityRepository;
import org.apache.poi.xwpf.usermodel.XWPFDocument;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import javax.imageio.ImageIO;
import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.Collections;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ReportServiceExportTest {

    @Mock
    private ReportRepository reportRepository;
    @Mock
    private VulnerabilityRepository vulnerabilityRepository;
    @Mock
    private OwaspTop10Repository owaspTop10Repository;

    @InjectMocks
    private ReportService reportService;

    @BeforeEach
    void setUp() {
        ReflectionTestUtils.setField(reportService, "uploadFolder",
                Paths.get("uploads").toAbsolutePath().toString());
    }

    @Test
    void exportFirstPassReport_fillsStatsAndVulnBlocks() throws Exception {
        Vulnerability critical = sampleVuln(1L, "远程命令执行", "严重", "命令注入", "业务侧描述-RCE", "建议升级组件");
        Vulnerability high = sampleVuln(2L, "SQL注入", "高危", "SQL注入", null, null);
        high.setSubsystemName("查询子系统");
        OwaspTop10 owasp = new OwaspTop10();
        owasp.setName("SQL注入");
        owasp.setDescription("OWASP-SQL描述");
        owasp.setRemediation("OWASP-SQL修复");

        when(vulnerabilityRepository.findRealBySystemNameAndSystemVersionAndDiscoveryType(
                eq("核心交易系统"), eq("v1.0.0"), eq("代码审计")))
                .thenReturn(Arrays.asList(critical, high));
        when(owaspTop10Repository.findByName("SQL注入")).thenReturn(Optional.of(owasp));

        byte[] bytes = reportService.exportReport("核心交易系统", "v1.0.0", "代码审计", false);
        Path out = Paths.get("target/sample-first-pass.docx");
        Files.createDirectories(out.getParent());
        Files.write(out, bytes);

        String text = extractDocumentText(bytes);
        assertTrue(text.contains("代码审计报告"), text);
        assertTrue(text.contains("报告摘要"), text);
        assertTrue(text.contains("整体风险评级"), text);
        assertTrue(text.contains("整改时限建议"), text);
        assertTrue(text.contains("核心交易系统"), text);
        assertTrue(text.contains("子系统名称"), text);
        assertTrue(text.contains("核心子系统"), text);
        assertTrue(text.contains("子系统名称：查询子系统"), text);
        assertTrue(text.contains("远程命令执行"), text);
        assertTrue(text.contains("SQL注入"), text);
        assertTrue(text.contains("[严重] 远程命令执行"), text);
        assertTrue(text.contains("SEC-AT-"), text);
        assertTrue(text.contains("业务侧描述-RCE"), text);
        assertTrue(text.contains("OWASP-SQL描述"), text);
        assertTrue(text.contains("SAST 扫描引擎") || text.contains("IDEA"), text);
        assertTrue(text.contains("附录 A"), text);
        assertFalse(text.contains("安全及支援业务线"), text);
        assertFalse(text.contains("编制单位"), text);
        assertFalse(text.contains("WASC"), text);
        assertFalse(Pattern.compile("\\$\\{[a-zA-Z]+\\}").matcher(text).find(),
                "Unresolved placeholders remain: " + text);

        VulnerabilityImportRequestDto imported = VulnerabilityDocxImportParser.parse(
                new ByteArrayInputStream(bytes));
        assertEquals("核心交易系统", imported.getSystemName());
        assertEquals("v1.0.0", imported.getSystemVersion());
        assertEquals("代码审计", imported.getDiscoveryType());
        assertEquals(2, imported.getFindings().size());
        assertEquals("远程命令执行", imported.getFindings().get(0).getName());
        assertEquals("核心子系统", imported.getFindings().get(0).getSubsystemName());
        assertEquals("VUL-1", imported.getFindings().get(0).getVulnNo());
        assertEquals("业务侧描述-RCE", imported.getFindings().get(0).getDescription());
        assertTrue(imported.getFindings().get(0).getVulContent().contains("测试步骤说明"));
        assertEquals("建议升级组件", imported.getFindings().get(0).getFixSuggestion());
        assertEquals("SQL注入", imported.getFindings().get(1).getName());
        assertEquals("查询子系统", imported.getFindings().get(1).getSubsystemName());
        assertEquals("OWASP-SQL描述", imported.getFindings().get(1).getDescription());
    }

    @Test
    void exportRetestReport_usesRetestTitleAndContent() throws Exception {
        Vulnerability vuln = sampleVuln(3L, "越权访问", "中危", "越权", "越权描述", "收敛权限");
        vuln.setRetestContent("复测验证已修复");
        vuln.setRetestResult("passed");
        vuln.setRetestDate("2026年07月20日");

        when(vulnerabilityRepository.findRealBySystemNameAndSystemVersionAndDiscoveryType(
                eq("核心交易系统"), eq("v1.0.0"), eq("渗透测试")))
                .thenReturn(Collections.singletonList(vuln));

        byte[] bytes = reportService.exportReport("核心交易系统", "v1.0.0", "渗透测试", true);
        Path out = Paths.get("target/sample-retest.docx");
        Files.write(out, bytes);

        String text = extractDocumentText(bytes);
        assertTrue(text.contains("渗透测试复测报告"), text);
        assertTrue(text.contains("整体风险评级"), text);
        assertTrue(text.contains("SEC-RT-"), text);
        assertTrue(text.contains("复测过程") || text.contains("复测结果"), text);
        assertTrue(text.contains("Burp Suite") || text.contains("Nmap"), text);
        assertTrue(text.contains("越权访问"), text);
        assertFalse(Pattern.compile("\\$\\{[a-zA-Z]+\\}").matcher(text).find(),
                "Unresolved placeholders remain: " + text);

        VulnerabilityImportRequestDto imported = VulnerabilityDocxImportParser.parse(
                new ByteArrayInputStream(bytes));
        assertEquals("渗透测试", imported.getDiscoveryType());
        assertEquals(1, imported.getFindings().size());
        assertEquals("越权访问", imported.getFindings().get(0).getName());
        assertEquals("复测验证已修复", imported.getFindings().get(0).getVulContent());
    }

    @Test
    void exportVulnerabilityReport_containsOnlySelectedVulnerabilityAndRemainsImportable() throws Exception {
        Vulnerability selected = sampleVuln(
                11L, "单条SQL注入", "高危", "SQL注入", "单条漏洞描述", "使用参数化查询");
        Vulnerability notSelected = sampleVuln(
                12L, "不应导出的漏洞", "严重", "命令注入", "其他描述", "其他建议");

        byte[] bytes = reportService.exportVulnerabilityReport(selected, false);
        String text = extractDocumentText(bytes);

        assertTrue(text.contains("单条SQL注入"), text);
        assertTrue(text.contains("单条漏洞描述"), text);
        assertFalse(text.contains(notSelected.getName()), text);

        VulnerabilityImportRequestDto imported = VulnerabilityDocxImportParser.parse(
                new ByteArrayInputStream(bytes));
        assertEquals("核心交易系统", imported.getSystemName());
        assertEquals("v1.0.0", imported.getSystemVersion());
        assertEquals("代码审计", imported.getDiscoveryType());
        assertEquals(1, imported.getFindings().size());
        assertEquals("单条SQL注入", imported.getFindings().get(0).getName());
        verifyNoInteractions(vulnerabilityRepository);
    }

    @Test
    void exportVulnerabilityReport_omitsConfirmedFalsePositive() throws Exception {
        Vulnerability falsePositive = sampleVuln(
                13L, "不应进入报告的误报", "高危", "SQL注入", "误报描述", "无需修复");
        falsePositive.setStatus("closed");
        falsePositive.setFixStatus("非漏洞");
        falsePositive.setCloseReasonType("non_vulnerability");

        byte[] bytes = reportService.exportVulnerabilityReport(falsePositive, false);
        String text = extractDocumentText(bytes);

        assertFalse(text.contains(falsePositive.getName()), text);
        assertTrue(text.contains("未发现新增安全漏洞") || text.contains("未发现需报告"), text);
        verifyNoInteractions(vulnerabilityRepository);
    }

    @Test
    void exportThenImport_preservesEmbeddedImagesInVulnerabilityDetailFields(@TempDir Path uploadDir)
            throws Exception {
        ReflectionTestUtils.setField(reportService, "uploadFolder", uploadDir.toString());

        byte[] sourceImage = createPng();
        Files.write(uploadDir.resolve("source.png"), sourceImage);

        Vulnerability vulnerability = sampleVuln(
                21L, "带图漏洞", "高危", "SQL注入",
                "漏洞概述\n![概述截图](/api/files/image/source.png)",
                "修复说明\n![修复截图](/api/files/image/source.png)");
        vulnerability.setVulContent("复现步骤\n![复现截图](/api/files/image/source.png)");

        byte[] report = reportService.exportVulnerabilityReport(vulnerability, false);
        Files.createDirectories(Paths.get("target"));
        Files.write(Paths.get("target/image-roundtrip.docx"), report);
        try (XWPFDocument document = new XWPFDocument(new ByteArrayInputStream(report))) {
            assertFalse(document.getAllPictures().isEmpty(), "导出的报告应包含嵌入图片");
        }

        VulnerabilityImportRequestDto imported = VulnerabilityDocxImportParser.parse(
                new ByteArrayInputStream(report), uploadDir.toString());
        assertEquals(1, imported.getFindings().size());
        VulnerabilityImportItemDto finding = imported.getFindings().get(0);

        assertImportedImage(finding.getDescription(), uploadDir, sourceImage);
        assertImportedImage(finding.getVulContent(), uploadDir, sourceImage);
        assertImportedImage(finding.getFixSuggestion(), uploadDir, sourceImage);
    }

    @Test
    void exportReport_keepsImagesAndTextInAdditionalVulnerabilityBlocks(@TempDir Path uploadDir)
            throws Exception {
        ReflectionTestUtils.setField(reportService, "uploadFolder", uploadDir.toString());

        byte[] sourceImage = createPng();
        Files.write(uploadDir.resolve("source.png"), sourceImage);

        Vulnerability first = sampleVuln(31L, "首条漏洞", "高危", "SQL注入", "首条描述", "首条建议");
        Vulnerability second = sampleVuln(32L, "第二条带图漏洞", "高危", "SQL注入",
                "第二漏洞描述", "第二修复建议");
        second.setVulContent("第二漏洞复现步骤\n![复现截图](/api/files/image/source.png)");

        when(vulnerabilityRepository.findRealBySystemNameAndSystemVersionAndDiscoveryType(
                eq("核心交易系统"), eq("v1.0.0"), eq("代码审计")))
                .thenReturn(Arrays.asList(first, second));

        byte[] bytes = reportService.exportReport("核心交易系统", "v1.0.0", "代码审计", false);
        Files.createDirectories(Paths.get("target"));
        Files.write(Paths.get("target/image-additional-block.docx"), bytes);

        String text = extractDocumentText(bytes);
        assertTrue(text.contains("第二条带图漏洞"), text);
        assertTrue(text.contains("第二漏洞复现步骤"),
                "第2个及之后漏洞块的测试过程文本应保留在报告中: " + text);

        try (XWPFDocument document = new XWPFDocument(new ByteArrayInputStream(bytes))) {
            assertFalse(document.getAllPictures().isEmpty(),
                    "第2个及之后漏洞块中的图片应嵌入报告（曾因 XmlBeans 先插入后修改被整体丢弃）");
        }
    }

    @Test
    void exportEmptyReport_showsNoFindingMessage() throws Exception {
        when(vulnerabilityRepository.findRealBySystemNameAndSystemVersionAndDiscoveryType(
                anyString(), anyString(), anyString()))
                .thenReturn(Collections.emptyList());

        byte[] bytes = reportService.exportReport("空系统", "v0.1", "代码审计", false);
        String text = extractDocumentText(bytes);
        assertTrue(text.contains("未发现新增安全漏洞") || text.contains("未发现需报告"), text);
        assertTrue(text.contains("未发现可报告风险"), text);
        assertTrue(text.contains("未发现需列入报告的关键问题"), text);
        assertTrue(text.contains("0") || text.contains("${totalCount}") == false, text);
    }

    private Vulnerability sampleVuln(Long id, String name, String severity, String type, String desc, String fix) {
        Vulnerability v = new Vulnerability();
        v.setId(id);
        v.setName(name);
        v.setSeverity(severity);
        v.setType(type);
        v.setDiscoveryDate("2026-07-15");
        v.setDiscoveryType("代码审计");
        v.setSystemName("核心交易系统");
        v.setSubsystemName("核心子系统");
        v.setSystemVersion("v1.0.0");
        v.setVulnNo("VUL-" + id);
        v.setVulContent("测试步骤说明\n![截图](http://example.invalid/a.png)");
        v.setCurrent_Vuln_Description(desc);
        v.setCurrent_Fix_Suggestion(fix);
        return v;
    }

    private byte[] createPng() throws IOException {
        BufferedImage image = new BufferedImage(2, 2, BufferedImage.TYPE_INT_RGB);
        image.setRGB(0, 0, 0x1F2937);
        image.setRGB(1, 0, 0x1677FF);
        image.setRGB(0, 1, 0xFFFFFF);
        image.setRGB(1, 1, 0xE5E7EB);
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        assertTrue(ImageIO.write(image, "png", output));
        return output.toByteArray();
    }

    private void assertImportedImage(String content, Path uploadDir, byte[] expectedImage) throws IOException {
        assertTrue(content != null && content.contains("![](/api/files/image/"), content);
        Matcher matcher = Pattern.compile("!\\[\\]\\(/api/files/image/([0-9a-f-]{36}\\.png)\\)")
                .matcher(content);
        assertTrue(matcher.find(), content);
        assertTrue(Arrays.equals(expectedImage, Files.readAllBytes(uploadDir.resolve(matcher.group(1)))));
    }

    private String extractDocumentText(byte[] docxBytes) throws Exception {
        // Prefer POI if document opens; fallback to raw XML text
        try (XWPFDocument doc = new XWPFDocument(new ByteArrayInputStream(docxBytes))) {
            StringBuilder sb = new StringBuilder();
            doc.getParagraphs().forEach(p -> sb.append(p.getText()).append('\n'));
            doc.getTables().forEach(t -> t.getRows().forEach(r -> r.getTableCells()
                    .forEach(c -> sb.append(c.getText()).append('\n'))));
            return sb.toString();
        } catch (Exception e) {
            StringBuilder xml = new StringBuilder();
            try (ZipInputStream zis = new ZipInputStream(new ByteArrayInputStream(docxBytes))) {
                ZipEntry entry;
                while ((entry = zis.getNextEntry()) != null) {
                    if ("word/document.xml".equals(entry.getName())) {
                        byte[] buf = readFully(zis);
                        xml.append(new String(buf));
                        break;
                    }
                }
            }
            return xml.toString().replaceAll("<[^>]+>", " ");
        }
    }

    /** Java 8 compatible replacement for InputStream.readAllBytes(). */
    private static byte[] readFully(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[4096];
        int n;
        while ((n = in.read(buffer)) != -1) {
            out.write(buffer, 0, n);
        }
        return out.toByteArray();
    }
}
