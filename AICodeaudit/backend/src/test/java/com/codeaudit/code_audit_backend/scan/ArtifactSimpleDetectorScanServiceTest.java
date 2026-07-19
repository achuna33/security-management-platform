package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.audit.SimpleAuditEngine;
import com.codeaudit.code_audit_backend.config.CallGraphRuntimeConfig;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.repository.ProjectConfigRepository;
import com.codeaudit.code_audit_backend.scan.incremental.IncrementalScanPlan;
import com.codeaudit.code_audit_backend.scan.incremental.IncrementalScanMode;
import com.codeaudit.code_audit_backend.scan.incremental.IncrementalSastFilter;
import com.codeaudit.code_audit_backend.service.ClassDecompileCacheService;
import com.codeaudit.code_audit_backend.service.EnvVariableService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static com.codeaudit.code_audit_backend.scan.ArtifactSimpleDetectorScanService.quickSqlScanHint;
import static com.codeaudit.code_audit_backend.scan.ArtifactSimpleDetectorScanService.containsAscii;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ArtifactSimpleDetectorScanServiceTest {

    @TempDir
    Path tempDir;

    @Mock
    private EnvVariableService envVariableService;
    @Mock
    private ProjectConfigRepository projectConfigRepository;

    @Test
    void scanAndCollect_detectsMyBatisXmlAndJavaProviderFromArchive() throws Exception {
        ArtifactSimpleDetectorScanService service = new ArtifactSimpleDetectorScanService(
                new SimpleAuditEngine(),
                envVariableService,
                projectConfigRepository,
                new CallGraphRuntimeConfig(2, "full"),
                new IncrementalSastFilter(),
                new ClassDecompileCacheService(256L));
        when(envVariableService.getValueAsList("Unzip_file_blackList"))
                .thenReturn(Collections.<String>emptyList());
        when(projectConfigRepository.findByProjectId(34L)).thenReturn(projectConfig(true));

        Path archive = tempDir.resolve("artifact.zip");
        writeArchive(archive,
                "src/main/resources/mapper/UserMapper.xml",
                "<mapper namespace=\"demo.UserMapper\">\n<select id=\"find\">select * from user order by ${sort}</select>\n</mapper>\n",
                "src/main/java/demo/UserSqlProvider.java",
                "package demo;\npublic class UserSqlProvider {\n  public String build(String sort) {\n    return \"select * from user order by \" + sort;\n  }\n}\n");

        List<VulnerabilityDTO> sink = new ArrayList<VulnerabilityDTO>();
        int count = service.scanAndCollect(scanContext(), archive, IncrementalScanPlan.fullScan("test"), sink);

        assertEquals(2, count);
        assertEquals(2, sink.size());
        assertTrue(containsFileSuffix(sink, "src/main/resources/mapper/UserMapper.xml"));
        assertTrue(containsFileSuffix(sink, "src/main/java/demo/UserSqlProvider.java"));
        assertTrue(allSqlInjection(sink));
    }

    @Test
    void scanAndCollect_incrementalMode_filtersUnchangedFiles() throws Exception {
        ArtifactSimpleDetectorScanService service = new ArtifactSimpleDetectorScanService(
                new SimpleAuditEngine(),
                envVariableService,
                projectConfigRepository,
                new CallGraphRuntimeConfig(2, "full"),
                new IncrementalSastFilter(),
                new ClassDecompileCacheService(256L));
        when(envVariableService.getValueAsList("Unzip_file_blackList"))
                .thenReturn(Collections.<String>emptyList());
        when(projectConfigRepository.findByProjectId(34L)).thenReturn(projectConfig(true));

        Path dir = tempDir.resolve("src");
        Files.createDirectories(dir.resolve("mapper"));
        Files.write(dir.resolve("mapper/UserMapper.xml"), Arrays.asList(
                "<mapper namespace=\"demo.UserMapper\">",
                "<select id=\"find\">select * from user order by ${sort}</select>",
                "</mapper>"
        ), StandardCharsets.UTF_8);
        Files.createDirectories(dir.resolve("java/demo"));
        Files.write(dir.resolve("java/demo/UserSqlProvider.java"), Arrays.asList(
                "package demo;",
                "public class UserSqlProvider {",
                "  public String build(String sort) {",
                "    return \"select * from user order by \" + sort;",
                "  }",
                "}"
        ), StandardCharsets.UTF_8);

        IncrementalScanPlan incrementalPlan = IncrementalScanPlan.builder()
                .mode(IncrementalScanMode.INCREMENTAL)
                .changedFiles(Collections.singletonList("mapper/UserMapper.xml"))
                .addedFiles(Collections.singletonList("mapper/UserMapper.xml"))
                .modifiedFiles(Collections.<String>emptyList())
                .deletedFiles(Collections.<String>emptyList())
                .impactMethodIds(Collections.<String>emptySet())
                .impactClassNames(Collections.<String>emptySet())
                .changeRatio(0.1)
                .dependencyManifestChanged(false)
                .reason("test")
                .build();

        List<VulnerabilityDTO> sink = new ArrayList<VulnerabilityDTO>();
        int count = service.scanAndCollect(scanContext(), dir, incrementalPlan, sink);

        assertEquals(1, count);
        assertEquals(1, sink.size());
        assertTrue(sink.get(0).getFile().endsWith("mapper/UserMapper.xml"));
        assertFalse(sink.get(0).getFile().endsWith("UserSqlProvider.java"));
    }

    @Test
    void scanAndCollect_skipsDependencyArchiveWhenScanDependenciesDisabled() throws Exception {
        ArtifactSimpleDetectorScanService service = new ArtifactSimpleDetectorScanService(
                new SimpleAuditEngine(),
                envVariableService,
                projectConfigRepository,
                new CallGraphRuntimeConfig(2, "full"),
                new IncrementalSastFilter(),
                new ClassDecompileCacheService(256L));
        when(envVariableService.getValueAsList("Unzip_file_blackList"))
                .thenReturn(Collections.<String>emptyList());
        when(projectConfigRepository.findByProjectId(34L)).thenReturn(projectConfig(false));

        Path archive = tempDir.resolve("app.jar");
        writeArchiveWithNestedDependency(archive,
                "src/main/java/demo/Safe.java",
                "package demo;\npublic class Safe { public String ok() { return \"ok\"; } }\n",
                "BOOT-INF/lib/dep.jar",
                "mapper/InjectedMapper.xml",
                "<mapper namespace=\"dep.Mapper\">\n<select id=\"find\">select * from t order by ${sort}</select>\n</mapper>\n");

        List<VulnerabilityDTO> sink = new ArrayList<VulnerabilityDTO>();
        int count = service.scanAndCollect(scanContext(), archive, IncrementalScanPlan.fullScan("test"), sink);

        assertEquals(0, count);
        assertTrue(sink.isEmpty());
    }

    @Test
    void scanAndCollect_includesDependencyArchiveWhenScanDependenciesEnabled() throws Exception {
        ArtifactSimpleDetectorScanService service = new ArtifactSimpleDetectorScanService(
                new SimpleAuditEngine(),
                envVariableService,
                projectConfigRepository,
                new CallGraphRuntimeConfig(2, "full"),
                new IncrementalSastFilter(),
                new ClassDecompileCacheService(256L));
        when(envVariableService.getValueAsList("Unzip_file_blackList"))
                .thenReturn(Collections.<String>emptyList());
        when(projectConfigRepository.findByProjectId(34L)).thenReturn(projectConfig(true));

        Path archive = tempDir.resolve("app.jar");
        writeArchiveWithNestedDependency(archive,
                "src/main/java/demo/Safe.java",
                "package demo;\npublic class Safe { public String ok() { return \"ok\"; } }\n",
                "BOOT-INF/lib/dep.jar",
                "mapper/InjectedMapper.xml",
                "<mapper namespace=\"dep.Mapper\">\n<select id=\"find\">select * from t order by ${sort}</select>\n</mapper>\n");

        List<VulnerabilityDTO> sink = new ArrayList<VulnerabilityDTO>();
        int count = service.scanAndCollect(scanContext(), archive, IncrementalScanPlan.fullScan("test"), sink);

        assertEquals(1, count);
        assertEquals(1, sink.size());
        assertTrue(sink.get(0).getFile().contains("BOOT-INF/lib/dep.jar!"));
    }

    @Test
    void scanAndCollect_skipsMacosxEntriesWhenBlacklistValueContainsNewlines() throws Exception {
        ArtifactSimpleDetectorScanService service = new ArtifactSimpleDetectorScanService(
                new SimpleAuditEngine(),
                envVariableService,
                projectConfigRepository,
                new CallGraphRuntimeConfig(2, "full"),
                new IncrementalSastFilter(),
                new ClassDecompileCacheService(256L));
        when(envVariableService.getValueAsList("Unzip_file_blackList"))
                .thenReturn(Collections.singletonList("__MACOSX/\nWEB-INF/lib/"));
        when(projectConfigRepository.findByProjectId(34L)).thenReturn(projectConfig(true));

        Path archive = tempDir.resolve("artifact.zip");
        writeArchive(archive,
                "__MACOSX/mapper/UserMapper.xml",
                "<mapper namespace=\"demo.UserMapper\">\n<select id=\"find\">select * from user order by ${sort}</select>\n</mapper>\n",
                "src/main/java/demo/UserSqlProvider.java",
                "package demo;\npublic class UserSqlProvider {\n  public String build(String sort) {\n    return \"select * from user order by \" + sort;\n  }\n}\n");

        List<VulnerabilityDTO> sink = new ArrayList<VulnerabilityDTO>();
        int count = service.scanAndCollect(scanContext(), archive, IncrementalScanPlan.fullScan("test"), sink);

        assertEquals(1, count);
        assertEquals(1, sink.size());
        assertTrue(sink.get(0).getFile().endsWith("src/main/java/demo/UserSqlProvider.java"));
    }

    @Test
    void quickSqlScanHint_skipsIrrelevantJavaAndClassFiles() {
        byte[] safeJava = "package demo; public class Safe { public String ok() { return \"ok\"; } }"
                .getBytes(StandardCharsets.UTF_8);
        assertFalse(quickSqlScanHint("src/main/java/demo/Safe.java", safeJava));
        assertFalse(quickSqlScanHint("BOOT-INF/classes/demo/Safe.class", new byte[] {0x00, 0x01}));

        byte[] mapperXml = "<mapper><select>order by ${sort}</select></mapper>"
                .getBytes(StandardCharsets.UTF_8);
        assertTrue(quickSqlScanHint("mapper/UserMapper.xml", mapperXml));

        byte[] riskyJava = "return \"select * from user order by \" + sort;"
                .getBytes(StandardCharsets.UTF_8);
        assertTrue(quickSqlScanHint("demo/UserSqlProvider.java", riskyJava));
        assertTrue(containsAscii(riskyJava, " order by ".getBytes(StandardCharsets.US_ASCII)));
    }

    @Test
    void quickSqlScanHint_keepsControllerSqlConcatenationCandidate() {
        byte[] controllerJava = ("@GetMapping(\"/search\")\n"
                + "public Map<String, Object> search(@RequestParam String keyword) {\n"
                + "  String simulatedSql = \"SELECT id, name, email, role FROM users WHERE name LIKE '%\" + keyword + \"%\'\";\n"
                + "  return java.util.Collections.emptyMap();\n"
                + "}\n").getBytes(StandardCharsets.UTF_8);

        assertTrue(quickSqlScanHint("src/main/java/com/example/SqlDataController.java", controllerJava));
    }

    @Test
    void quickSqlScanHint_skipsPomXmlEvenWithMavenPlaceholders() {
        byte[] pomXml = ("<project>\n"
                + "  <properties>\n"
                + "    <mybatis.version>${mybatis.version}</mybatis.version>\n"
                + "  </properties>\n"
                + "</project>\n").getBytes(StandardCharsets.UTF_8);

        assertFalse(quickSqlScanHint("pom.xml", pomXml));
    }

    @Test
    void quickSqlScanHint_skipsApplicationContextXmlEvenWithPlaceholders() {
        byte[] applicationContextXml = ("<beans>\n"
                + "  <bean id=\"dataSource\" class=\"org.springframework.jndi.JndiObjectFactoryBean\">\n"
                + "    <property name=\"jndiName\" value=\"${jdbc.jndiName}\"/>\n"
                + "  </bean>\n"
                + "</beans>\n").getBytes(StandardCharsets.UTF_8);

        assertFalse(quickSqlScanHint("src/main/resources/applicationContext.xml", applicationContextXml));
    }

    private ScanExecutionContext scanContext() {
        return ScanExecutionContext.builder()
                .projectId(34L)
                .taskId(99L)
                .engine("INTERNAL")
                .triggerSource("web-ui")
                .progressReporter(new ScanProgressReporter() {
                    @Override
                    public void update(int progressPercent, ScanStage stage, String detailMessage) {
                    }

                    @Override
                    public void checkCancelled() {
                    }
                })
                .build();
    }

    private ProjectConfig projectConfig(boolean scanDependencies) {
        ProjectConfig config = new ProjectConfig();
        config.setProjectId(34L);
        config.setScanDependencies(scanDependencies);
        return config;
    }

    private void writeArchive(Path archive, String firstPath, String firstContent,
                              String secondPath, String secondContent) throws Exception {
        ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(archive));
        try {
            putEntry(zos, firstPath, firstContent);
            putEntry(zos, secondPath, secondContent);
        } finally {
            zos.close();
        }
    }

    private void writeArchiveWithNestedDependency(Path archive,
                                                  String rootPath,
                                                  String rootContent,
                                                  String nestedArchivePath,
                                                  String nestedEntryPath,
                                                  String nestedEntryContent) throws Exception {
        ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(archive));
        try {
            putEntry(zos, rootPath, rootContent);
            putBinaryEntry(zos, nestedArchivePath, nestedArchiveBytes(nestedEntryPath, nestedEntryContent));
        } finally {
            zos.close();
        }
    }

    private void putEntry(ZipOutputStream zos, String path, String content) throws Exception {
        ZipEntry entry = new ZipEntry(path);
        zos.putNextEntry(entry);
        zos.write(content.getBytes(StandardCharsets.UTF_8));
        zos.closeEntry();
    }

    private void putBinaryEntry(ZipOutputStream zos, String path, byte[] content) throws Exception {
        ZipEntry entry = new ZipEntry(path);
        zos.putNextEntry(entry);
        zos.write(content);
        zos.closeEntry();
    }

    private byte[] nestedArchiveBytes(String path, String content) throws Exception {
        java.io.ByteArrayOutputStream baos = new java.io.ByteArrayOutputStream();
        ZipOutputStream zos = new ZipOutputStream(baos);
        try {
            putEntry(zos, path, content);
        } finally {
            zos.close();
        }
        return baos.toByteArray();
    }

    private boolean containsFileSuffix(List<VulnerabilityDTO> sink, String suffix) {
        for (VulnerabilityDTO dto : sink) {
            if (dto.getFile() != null && dto.getFile().endsWith(suffix)) {
                return true;
            }
        }
        return false;
    }

    private boolean allSqlInjection(List<VulnerabilityDTO> sink) {
        for (VulnerabilityDTO dto : sink) {
            if (!"SQL_INJECTION".equals(dto.getType())) {
                return false;
            }
        }
        return true;
    }
}
