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
import org.springframework.test.util.ReflectionTestUtils;

import java.io.IOException;
import java.nio.charset.Charset;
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
import static org.junit.jupiter.api.Assertions.assertNull;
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
    private com.codeaudit.code_audit_backend.service.ComponentIgnoreRuleService componentIgnoreRuleService;
    @Mock
    private ProjectConfigRepository projectConfigRepository;

    @Test
    void scanAndCollect_detectsMyBatisXmlAndJavaProviderFromArchive() throws Exception {
        ArtifactSimpleDetectorScanService service = new ArtifactSimpleDetectorScanService(
                new SimpleAuditEngine(),
                envVariableService,
                componentIgnoreRuleService,
                projectConfigRepository,
                new CallGraphRuntimeConfig(2, "full"),
                new IncrementalSastFilter(),
                new ClassDecompileCacheService(256L),
                ScanStageExecutorService.direct());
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
    void scanAndCollect_skipsComponentIgnoredDirectoryAndJar() throws Exception {
        ArtifactSimpleDetectorScanService service = new ArtifactSimpleDetectorScanService(
                new SimpleAuditEngine(),
                envVariableService,
                componentIgnoreRuleService,
                projectConfigRepository,
                new CallGraphRuntimeConfig(2, "full"),
                new IncrementalSastFilter(),
                new ClassDecompileCacheService(256L),
                ScanStageExecutorService.direct());
        when(envVariableService.getValueAsList("Unzip_file_blackList"))
                .thenReturn(Collections.<String>emptyList());
        when(projectConfigRepository.findByProjectId(34L)).thenReturn(projectConfig(true));
        // 名单：npm/lodash（目录前缀）+ maven/spring-core（jar 主干）
        when(componentIgnoreRuleService.findEnabledEntries()).thenReturn(Arrays.asList(
                com.codeaudit.code_audit_backend.utils.archive.ComponentIgnoreMatcher.entry("NPM", "lodash"),
                com.codeaudit.code_audit_backend.utils.archive.ComponentIgnoreMatcher.entry("MAVEN", "spring-core")));

        String provider = "package demo;\npublic class P {\n  public String build(String sort) {\n"
                + "    return \"select * from user order by \" + sort;\n  }\n}\n";
        // 源码命中 + node_modules 下同内容（应被名单跳过）+ 嵌套依赖 jar 内同内容（应被名单跳过）
        Path full = tempDir.resolve("ignored-full.zip");
        java.util.zip.ZipOutputStream zos = new java.util.zip.ZipOutputStream(Files.newOutputStream(full));
        putEntry(zos, "src/main/java/demo/Keep.java", provider);
        putEntry(zos, "node_modules/lodash/src/x.java", provider);
        putBinaryEntry(zos, "libs/spring-core-5.3.20.jar",
                nestedArchiveBytes("com/dep/Dep.java", provider));
        zos.close();

        List<VulnerabilityDTO> sink = new ArrayList<VulnerabilityDTO>();
        service.scanAndCollect(scanContext(), full, IncrementalScanPlan.fullScan("test"), sink);

        assertEquals(1, sink.size());
        assertTrue(containsFileSuffix(sink, "src/main/java/demo/Keep.java"));
        assertFalse(containsFileSuffix(sink, "node_modules/lodash/src/x.java"));
        assertFalse(containsFileSuffix(sink, "spring-core"));
    }

    @Test
    void scanAndCollect_incrementalMode_filtersUnchangedFiles() throws Exception {
        ArtifactSimpleDetectorScanService service = new ArtifactSimpleDetectorScanService(
                new SimpleAuditEngine(),
                envVariableService,
                componentIgnoreRuleService,
                projectConfigRepository,
                new CallGraphRuntimeConfig(2, "full"),
                new IncrementalSastFilter(),
                new ClassDecompileCacheService(256L),
                ScanStageExecutorService.direct());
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
    void scanAndCollect_skipsDependencyArchiveWhenComponentScanDisabled() throws Exception {
        ArtifactSimpleDetectorScanService service = new ArtifactSimpleDetectorScanService(
                new SimpleAuditEngine(),
                envVariableService,
                componentIgnoreRuleService,
                projectConfigRepository,
                new CallGraphRuntimeConfig(2, "full"),
                new IncrementalSastFilter(),
                new ClassDecompileCacheService(256L),
                ScanStageExecutorService.direct());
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
    void scanAndCollect_skipsNestedJarInArbitraryDirectoryWhenComponentScanDisabled() throws Exception {
        ArtifactSimpleDetectorScanService service = new ArtifactSimpleDetectorScanService(
                new SimpleAuditEngine(),
                envVariableService,
                componentIgnoreRuleService,
                projectConfigRepository,
                new CallGraphRuntimeConfig(2, "full"),
                new IncrementalSastFilter(),
                new ClassDecompileCacheService(256L),
                ScanStageExecutorService.direct());
        when(envVariableService.getValueAsList("Unzip_file_blackList"))
                .thenReturn(Collections.<String>emptyList());
        ProjectConfig config = projectConfig(false);
        config.setScanDependencies(true);
        when(projectConfigRepository.findByProjectId(34L)).thenReturn(config);

        Path archive = tempDir.resolve("source-bundle.zip");
        writeArchiveWithNestedDependency(archive,
                "src/main/java/demo/Safe.java",
                "package demo; public class Safe {}",
                "DB/update/v1/update.jar",
                "mapper/InjectedMapper.xml",
                "<mapper><select>select * from t order by ${sort}</select></mapper>");

        List<VulnerabilityDTO> sink = new ArrayList<VulnerabilityDTO>();
        int count = service.scanAndCollect(
                scanContext(), archive, IncrementalScanPlan.fullScan("test"), sink);

        assertEquals(0, count);
        assertTrue(sink.isEmpty());
    }

    @Test
    void scanAndCollect_includesDependencyArchiveWhenComponentScanEnabled() throws Exception {
        ArtifactSimpleDetectorScanService service = new ArtifactSimpleDetectorScanService(
                new SimpleAuditEngine(),
                envVariableService,
                componentIgnoreRuleService,
                projectConfigRepository,
                new CallGraphRuntimeConfig(2, "full"),
                new IncrementalSastFilter(),
                new ClassDecompileCacheService(256L),
                ScanStageExecutorService.direct());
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
    void scanAndCollect_detectsGoSqlInjectionFromDirectory() throws Exception {
        ArtifactSimpleDetectorScanService service = new ArtifactSimpleDetectorScanService(
                new SimpleAuditEngine(),
                envVariableService,
                componentIgnoreRuleService,
                projectConfigRepository,
                new CallGraphRuntimeConfig(2, "full"),
                new IncrementalSastFilter(),
                new ClassDecompileCacheService(256L),
                ScanStageExecutorService.direct());
        when(envVariableService.getValueAsList("Unzip_file_blackList"))
                .thenReturn(Collections.<String>emptyList());
        when(projectConfigRepository.findByProjectId(34L)).thenReturn(projectConfig(true));

        Path dir = Files.createDirectories(tempDir.resolve("go-src"));
        Files.write(dir.resolve("handler.go"), Arrays.asList(
                "package demo",
                "import (",
                "  \"database/sql\"",
                "  \"net/http\"",
                ")",
                "func search(r *http.Request, db *sql.DB) {",
                "  name := r.FormValue(\"name\")",
                "  query := \"select * from users where name = '\" + name + \"'\"",
                "  db.Query(query)",
                "}"
        ), StandardCharsets.UTF_8);

        List<VulnerabilityDTO> sink = new ArrayList<VulnerabilityDTO>();
        int count = service.scanAndCollect(goScanContext(), dir, IncrementalScanPlan.fullScan("test"), sink);

        assertEquals(1, count);
        assertEquals(1, sink.size());
        assertEquals("SQL_INJECTION", sink.get(0).getType());
        assertTrue(sink.get(0).getFile().endsWith("handler.go"));
        assertEquals(Boolean.TRUE, sink.get(0).getHit());
    }

    @Test
    void scanAndCollect_detectsGoCommandInjectionFromDirectory() throws Exception {
        ArtifactSimpleDetectorScanService service = new ArtifactSimpleDetectorScanService(
                new SimpleAuditEngine(),
                envVariableService,
                componentIgnoreRuleService,
                projectConfigRepository,
                new CallGraphRuntimeConfig(2, "full"),
                new IncrementalSastFilter(),
                new ClassDecompileCacheService(256L),
                ScanStageExecutorService.direct());
        when(envVariableService.getValueAsList("Unzip_file_blackList"))
                .thenReturn(Collections.<String>emptyList());
        when(projectConfigRepository.findByProjectId(34L)).thenReturn(projectConfig(true));

        Path dir = Files.createDirectories(tempDir.resolve("go-cmd-src"));
        Files.write(dir.resolve("handler.go"), Arrays.asList(
                "package demo",
                "import (",
                "  \"net/http\"",
                "  \"os/exec\"",
                ")",
                "func ping(r *http.Request) {",
                "  host := r.URL.Query().Get(\"host\")",
                "  cmd := \"ping -c 1 \" + host",
                "  exec.Command(\"sh\", \"-c\", cmd).Run()",
                "}"
        ), StandardCharsets.UTF_8);

        List<VulnerabilityDTO> sink = new ArrayList<VulnerabilityDTO>();
        int count = service.scanAndCollect(goScanContext(), dir, IncrementalScanPlan.fullScan("test"), sink);

        assertEquals(1, count);
        assertEquals(1, sink.size());
        assertEquals("COMMAND_INJECTION", sink.get(0).getType());
        assertTrue(sink.get(0).getFile().endsWith("handler.go"));
        assertEquals(Boolean.TRUE, sink.get(0).getHit());
    }

    @Test
    void scanAndCollect_detectsGoPathTraversalFromDirectory() throws Exception {
        ArtifactSimpleDetectorScanService service = new ArtifactSimpleDetectorScanService(
                new SimpleAuditEngine(),
                envVariableService,
                componentIgnoreRuleService,
                projectConfigRepository,
                new CallGraphRuntimeConfig(2, "full"),
                new IncrementalSastFilter(),
                new ClassDecompileCacheService(256L),
                ScanStageExecutorService.direct());
        when(envVariableService.getValueAsList("Unzip_file_blackList"))
                .thenReturn(Collections.<String>emptyList());
        when(projectConfigRepository.findByProjectId(34L)).thenReturn(projectConfig(true));

        Path dir = Files.createDirectories(tempDir.resolve("go-path-src"));
        Files.write(dir.resolve("handler.go"), Arrays.asList(
                "package demo",
                "import (",
                "  \"net/http\"",
                "  \"os\"",
                ")",
                "func download(r *http.Request) {",
                "  file := r.URL.Query().Get(\"file\")",
                "  os.ReadFile(file)",
                "}"
        ), StandardCharsets.UTF_8);

        List<VulnerabilityDTO> sink = new ArrayList<VulnerabilityDTO>();
        int count = service.scanAndCollect(goScanContext(), dir, IncrementalScanPlan.fullScan("test"), sink);

        assertEquals(1, count);
        assertEquals(1, sink.size());
        assertEquals("PATH_TRAVERSAL", sink.get(0).getType());
        assertTrue(sink.get(0).getFile().endsWith("handler.go"));
        assertEquals(Boolean.TRUE, sink.get(0).getHit());
    }

    @Test
    void scanAndCollect_detectsGoSsrfFromDirectory() throws Exception {
        ArtifactSimpleDetectorScanService service = new ArtifactSimpleDetectorScanService(
                new SimpleAuditEngine(),
                envVariableService,
                componentIgnoreRuleService,
                projectConfigRepository,
                new CallGraphRuntimeConfig(2, "full"),
                new IncrementalSastFilter(),
                new ClassDecompileCacheService(256L),
                ScanStageExecutorService.direct());
        when(envVariableService.getValueAsList("Unzip_file_blackList"))
                .thenReturn(Collections.<String>emptyList());
        when(projectConfigRepository.findByProjectId(34L)).thenReturn(projectConfig(true));

        Path dir = Files.createDirectories(tempDir.resolve("go-ssrf-src"));
        Files.write(dir.resolve("handler.go"), Arrays.asList(
                "package demo",
                "import (",
                "  \"net/http\"",
                ")",
                "func proxy(r *http.Request) {",
                "  target := r.URL.Query().Get(\"url\")",
                "  http.Get(target)",
                "}"
        ), StandardCharsets.UTF_8);

        List<VulnerabilityDTO> sink = new ArrayList<VulnerabilityDTO>();
        int count = service.scanAndCollect(goScanContext(), dir, IncrementalScanPlan.fullScan("test"), sink);

        assertEquals(1, count);
        assertEquals(1, sink.size());
        assertEquals("SSRF", sink.get(0).getType());
        assertTrue(sink.get(0).getFile().endsWith("handler.go"));
        assertEquals(Boolean.TRUE, sink.get(0).getHit());
    }

    @Test
    void scanAndCollect_detectsGoInsecureTlsFromDirectory() throws Exception {
        ArtifactSimpleDetectorScanService service = new ArtifactSimpleDetectorScanService(
                new SimpleAuditEngine(),
                envVariableService,
                componentIgnoreRuleService,
                projectConfigRepository,
                new CallGraphRuntimeConfig(2, "full"),
                new IncrementalSastFilter(),
                new ClassDecompileCacheService(256L),
                ScanStageExecutorService.direct());
        when(envVariableService.getValueAsList("Unzip_file_blackList"))
                .thenReturn(Collections.<String>emptyList());
        when(projectConfigRepository.findByProjectId(34L)).thenReturn(projectConfig(true));

        Path dir = Files.createDirectories(tempDir.resolve("go-tls-src"));
        Files.write(dir.resolve("client.go"), Arrays.asList(
                "package demo",
                "import \"crypto/tls\"",
                "func client() {",
                "  cfg := &tls.Config{",
                "    InsecureSkipVerify: true,",
                "  }",
                "  _ = cfg",
                "}"
        ), StandardCharsets.UTF_8);

        List<VulnerabilityDTO> sink = new ArrayList<VulnerabilityDTO>();
        int count = service.scanAndCollect(goScanContext(), dir, IncrementalScanPlan.fullScan("test"), sink);

        assertEquals(1, count);
        assertEquals(1, sink.size());
        assertEquals("INSECURE_TLS_CONFIG", sink.get(0).getType());
        assertTrue(sink.get(0).getFile().endsWith("client.go"));
        assertEquals(Boolean.TRUE, sink.get(0).getHit());
    }

    @Test
    void scanAndCollect_detectsGoHardcodedCredentialFromDirectory() throws Exception {
        ArtifactSimpleDetectorScanService service = new ArtifactSimpleDetectorScanService(
                new SimpleAuditEngine(),
                envVariableService,
                componentIgnoreRuleService,
                projectConfigRepository,
                new CallGraphRuntimeConfig(2, "full"),
                new IncrementalSastFilter(),
                new ClassDecompileCacheService(256L),
                ScanStageExecutorService.direct());
        when(envVariableService.getValueAsList("Unzip_file_blackList"))
                .thenReturn(Collections.<String>emptyList());
        when(projectConfigRepository.findByProjectId(34L)).thenReturn(projectConfig(true));

        Path dir = Files.createDirectories(tempDir.resolve("go-secret-src"));
        Files.write(dir.resolve("config.go"), Arrays.asList(
                "package demo",
                "func config() {",
                "  apiToken := \"ghp_1234567890abcdef\"",
                "  _ = apiToken",
                "}"
        ), StandardCharsets.UTF_8);

        List<VulnerabilityDTO> sink = new ArrayList<VulnerabilityDTO>();
        int count = service.scanAndCollect(goScanContext(), dir, IncrementalScanPlan.fullScan("test"), sink);

        assertEquals(1, count);
        assertEquals(1, sink.size());
        assertEquals("HARDCODED_CREDENTIALS", sink.get(0).getType());
        assertTrue(sink.get(0).getFile().endsWith("config.go"));
        assertEquals(Boolean.TRUE, sink.get(0).getHit());
    }

    @Test
    void scanAndCollect_detectsGoWeakCryptoFromDirectory() throws Exception {
        ArtifactSimpleDetectorScanService service = new ArtifactSimpleDetectorScanService(
                new SimpleAuditEngine(),
                envVariableService,
                componentIgnoreRuleService,
                projectConfigRepository,
                new CallGraphRuntimeConfig(2, "full"),
                new IncrementalSastFilter(),
                new ClassDecompileCacheService(256L),
                ScanStageExecutorService.direct());
        when(envVariableService.getValueAsList("Unzip_file_blackList"))
                .thenReturn(Collections.<String>emptyList());
        when(projectConfigRepository.findByProjectId(34L)).thenReturn(projectConfig(true));

        Path dir = Files.createDirectories(tempDir.resolve("go-weak-crypto-src"));
        Files.write(dir.resolve("crypto.go"), Arrays.asList(
                "package demo",
                "import \"crypto/sha1\"",
                "func checksum(input []byte) []byte {",
                "  sum := sha1.Sum(input)",
                "  return sum[:]",
                "}"
        ), StandardCharsets.UTF_8);

        List<VulnerabilityDTO> sink = new ArrayList<VulnerabilityDTO>();
        int count = service.scanAndCollect(goScanContext(), dir, IncrementalScanPlan.fullScan("test"), sink);

        assertEquals(1, count);
        assertEquals(1, sink.size());
        assertEquals("INSECURE_ENCRYPTION", sink.get(0).getType());
        assertTrue(sink.get(0).getFile().endsWith("crypto.go"));
        assertEquals(Boolean.TRUE, sink.get(0).getHit());
    }

    @Test
    void scanAndCollect_detectsGoWeakRandomFromDirectory() throws Exception {
        ArtifactSimpleDetectorScanService service = new ArtifactSimpleDetectorScanService(
                new SimpleAuditEngine(),
                envVariableService,
                componentIgnoreRuleService,
                projectConfigRepository,
                new CallGraphRuntimeConfig(2, "full"),
                new IncrementalSastFilter(),
                new ClassDecompileCacheService(256L),
                ScanStageExecutorService.direct());
        when(envVariableService.getValueAsList("Unzip_file_blackList"))
                .thenReturn(Collections.<String>emptyList());
        when(projectConfigRepository.findByProjectId(34L)).thenReturn(projectConfig(true));

        Path dir = Files.createDirectories(tempDir.resolve("go-weak-random-src"));
        Files.write(dir.resolve("token.go"), Arrays.asList(
                "package demo",
                "import \"math/rand\"",
                "func token() int64 {",
                "  sessionToken := rand.Int63()",
                "  return sessionToken",
                "}"
        ), StandardCharsets.UTF_8);

        List<VulnerabilityDTO> sink = new ArrayList<VulnerabilityDTO>();
        int count = service.scanAndCollect(goScanContext(), dir, IncrementalScanPlan.fullScan("test"), sink);

        assertEquals(1, count);
        assertEquals(1, sink.size());
        assertEquals("WEAK_RANDOMNESS", sink.get(0).getType());
        assertTrue(sink.get(0).getFile().endsWith("token.go"));
        assertEquals(Boolean.TRUE, sink.get(0).getHit());
    }

    @Test
    void scanAndCollect_detectsGoJwtAuthBypassFromDirectory() throws Exception {
        ArtifactSimpleDetectorScanService service = new ArtifactSimpleDetectorScanService(
                new SimpleAuditEngine(),
                envVariableService,
                componentIgnoreRuleService,
                projectConfigRepository,
                new CallGraphRuntimeConfig(2, "full"),
                new IncrementalSastFilter(),
                new ClassDecompileCacheService(256L),
                ScanStageExecutorService.direct());
        when(envVariableService.getValueAsList("Unzip_file_blackList"))
                .thenReturn(Collections.<String>emptyList());
        when(projectConfigRepository.findByProjectId(34L)).thenReturn(projectConfig(true));

        Path dir = Files.createDirectories(tempDir.resolve("go-jwt-src"));
        Files.write(dir.resolve("auth.go"), Arrays.asList(
                "package demo",
                "import \"github.com/golang-jwt/jwt/v4\"",
                "func verify(tokenString string, secret []byte) (*jwt.Token, error) {",
                "  return jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {",
                "    return secret, nil",
                "  })",
                "}"
        ), StandardCharsets.UTF_8);

        List<VulnerabilityDTO> sink = new ArrayList<VulnerabilityDTO>();
        int count = service.scanAndCollect(goScanContext(), dir, IncrementalScanPlan.fullScan("test"), sink);

        assertEquals(1, count);
        assertEquals(1, sink.size());
        assertEquals("JWT_AUTH_BYPASS", sink.get(0).getType());
        assertTrue(sink.get(0).getFile().endsWith("auth.go"));
        assertEquals(Boolean.TRUE, sink.get(0).getHit());
    }

    @Test
    void scanAndCollect_detectsGoAuthMiddlewareBypassFromDirectory() throws Exception {
        ArtifactSimpleDetectorScanService service = new ArtifactSimpleDetectorScanService(
                new SimpleAuditEngine(),
                envVariableService,
                componentIgnoreRuleService,
                projectConfigRepository,
                new CallGraphRuntimeConfig(2, "full"),
                new IncrementalSastFilter(),
                new ClassDecompileCacheService(256L),
                ScanStageExecutorService.direct());
        when(envVariableService.getValueAsList("Unzip_file_blackList"))
                .thenReturn(Collections.<String>emptyList());
        when(projectConfigRepository.findByProjectId(34L)).thenReturn(projectConfig(true));

        Path dir = Files.createDirectories(tempDir.resolve("go-auth-src"));
        Files.write(dir.resolve("middleware.go"), Arrays.asList(
                "package demo",
                "func Auth(next http.Handler) http.Handler {",
                "  return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {",
                "    if r.Header.Get(\"Authorization\") == \"\" {",
                "      http.Error(w, \"unauthorized\", http.StatusUnauthorized)",
                "    }",
                "    next.ServeHTTP(w, r)",
                "  })",
                "}"
        ), StandardCharsets.UTF_8);

        List<VulnerabilityDTO> sink = new ArrayList<VulnerabilityDTO>();
        int count = service.scanAndCollect(goScanContext(), dir, IncrementalScanPlan.fullScan("test"), sink);

        assertEquals(1, count);
        assertEquals(1, sink.size());
        assertEquals("AUTH_BYPASS", sink.get(0).getType());
        assertTrue(sink.get(0).getFile().endsWith("middleware.go"));
        assertEquals(Boolean.TRUE, sink.get(0).getHit());
    }

    @Test
    void scanAndCollect_skipsMacosxEntriesWhenBlacklistValueContainsNewlines() throws Exception {
        ArtifactSimpleDetectorScanService service = new ArtifactSimpleDetectorScanService(
                new SimpleAuditEngine(),
                envVariableService,
                componentIgnoreRuleService,
                projectConfigRepository,
                new CallGraphRuntimeConfig(2, "full"),
                new IncrementalSastFilter(),
                new ClassDecompileCacheService(256L),
                ScanStageExecutorService.direct());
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
    void scanAndCollect_skipsOversizedArchiveEntryButKeepsScanning() throws Exception {
        ArtifactSimpleDetectorScanService service = new ArtifactSimpleDetectorScanService(
                new SimpleAuditEngine(),
                envVariableService,
                componentIgnoreRuleService,
                projectConfigRepository,
                new CallGraphRuntimeConfig(1, "full"),
                new IncrementalSastFilter(),
                new ClassDecompileCacheService(256L),
                ScanStageExecutorService.direct());
        when(envVariableService.getValueAsList("Unzip_file_blackList"))
                .thenReturn(Collections.<String>emptyList());
        when(projectConfigRepository.findByProjectId(34L)).thenReturn(projectConfig(true));

        Path archive = tempDir.resolve("oversized.zip");
        writeArchive(archive,
                "src/main/java/demo/Huge.java",
                repeat('a', 256),
                "src/main/resources/mapper/UserMapper.xml",
                "<mapper><select>select * from users order by ${sort}</select></mapper>");

        List<VulnerabilityDTO> sink = new ArrayList<VulnerabilityDTO>();
        int count = service.scanAndCollect(
                scanContext(),
                archive,
                IncrementalScanPlan.fullScan("test"),
                sink,
                128L,
                1024L);

        assertEquals(1, count);
        assertEquals(1, sink.size());
        assertTrue(containsFileSuffix(sink, "src/main/resources/mapper/UserMapper.xml"));
    }

    @Test
    void scanAndCollect_reportsCoverageWarningForOversizedArchiveEntry() throws Exception {
        ArtifactSimpleDetectorScanService service = new ArtifactSimpleDetectorScanService(
                new SimpleAuditEngine(),
                envVariableService,
                componentIgnoreRuleService,
                projectConfigRepository,
                new CallGraphRuntimeConfig(1, "full"),
                new IncrementalSastFilter(),
                new ClassDecompileCacheService(256L),
                ScanStageExecutorService.direct());
        when(envVariableService.getValueAsList("Unzip_file_blackList"))
                .thenReturn(Collections.<String>emptyList());
        when(projectConfigRepository.findByProjectId(34L)).thenReturn(projectConfig(true));

        Path archive = tempDir.resolve("oversized-warning.zip");
        writeArchive(archive,
                "src/main/java/demo/Huge.java",
                repeat('a', 256),
                "src/main/resources/mapper/UserMapper.xml",
                "<mapper><select>select * from users order by ${sort}</select></mapper>");

        ArtifactDetectorScanResult result = service.scanAndCollectDetailed(
                scanContext(),
                archive,
                IncrementalScanPlan.fullScan("test"),
                new ArrayList<VulnerabilityDTO>(),
                128L,
                1024L);

        assertEquals(Integer.valueOf(1), result.getSkippedByReason().get("oversizedEntry"));
        assertTrue(result.getWarnings().stream()
                .anyMatch(warning -> "ARTIFACT_ENTRY_SIZE_LIMIT_EXCEEDED".equals(warning.getCode())));
    }

    @Test
    void scanAndCollect_reportsCoverageWarningWhenTotalBudgetIsExceeded() throws Exception {
        ArtifactSimpleDetectorScanService service = new ArtifactSimpleDetectorScanService(
                new SimpleAuditEngine(),
                envVariableService,
                componentIgnoreRuleService,
                projectConfigRepository,
                new CallGraphRuntimeConfig(1, "full"),
                new IncrementalSastFilter(),
                new ClassDecompileCacheService(256L),
                ScanStageExecutorService.direct());
        when(envVariableService.getValueAsList("Unzip_file_blackList"))
                .thenReturn(Collections.<String>emptyList());
        when(projectConfigRepository.findByProjectId(34L)).thenReturn(projectConfig(true));

        Path dir = Files.createDirectories(tempDir.resolve("total-budget"));
        Files.write(dir.resolve("First.java"), repeat('a', 100).getBytes(StandardCharsets.UTF_8));
        Files.write(dir.resolve("Second.java"), repeat('b', 100).getBytes(StandardCharsets.UTF_8));

        ArtifactDetectorScanResult result = service.scanAndCollectDetailed(
                scanContext(),
                dir,
                IncrementalScanPlan.fullScan("test"),
                new ArrayList<VulnerabilityDTO>(),
                128L,
                150L);

        assertEquals(Integer.valueOf(1), result.getSkippedByReason().get("totalLimitExceeded"));
        assertTrue(result.getWarnings().stream()
                .anyMatch(warning -> "ARTIFACT_TOTAL_LIMIT_EXCEEDED".equals(warning.getCode())));
    }

    @Test
    void scanAndCollect_skipsOversizedDirectoryEntriesButKeepsScanning() throws Exception {
        ArtifactSimpleDetectorScanService service = new ArtifactSimpleDetectorScanService(
                new SimpleAuditEngine(),
                envVariableService,
                componentIgnoreRuleService,
                projectConfigRepository,
                new CallGraphRuntimeConfig(1, "full"),
                new IncrementalSastFilter(),
                new ClassDecompileCacheService(256L),
                ScanStageExecutorService.direct());
        when(envVariableService.getValueAsList("Unzip_file_blackList"))
                .thenReturn(Collections.<String>emptyList());
        when(projectConfigRepository.findByProjectId(34L)).thenReturn(projectConfig(true));

        Path dir = Files.createDirectories(tempDir.resolve("many"));
        Files.write(dir.resolve("Huge.java"), repeat('b', 256).getBytes(StandardCharsets.UTF_8));
        Files.write(dir.resolve("UserMapper.xml"), Arrays.asList(
                "<mapper>",
                "  <select>select * from users order by ${sort}</select>",
                "</mapper>"
        ), StandardCharsets.UTF_8);

        List<VulnerabilityDTO> sink = new ArrayList<VulnerabilityDTO>();
        int count = service.scanAndCollect(
                scanContext(),
                dir,
                IncrementalScanPlan.fullScan("test"),
                sink,
                128L,
                1024L);

        assertEquals(1, count);
        assertEquals(1, sink.size());
        assertTrue(containsFileSuffix(sink, "UserMapper.xml"));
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
    void quickSqlScanHint_skipsJavaWithOnlyDollarPlaceholder() {
        byte[] templateJava = ("package demo;\n"
                + "public class TemplateHolder {\n"
                + "  String endpoint = \"${service.endpoint}\";\n"
                + "}\n").getBytes(StandardCharsets.UTF_8);

        assertFalse(quickSqlScanHint("src/main/java/demo/TemplateHolder.java", templateJava));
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
    void quickSqlScanHint_keepsGoSqlCandidate() {
        byte[] handlerGo = ("package demo\n"
                + "import \"database/sql\"\n"
                + "import \"fmt\"\n"
                + "func search(name string, db *sql.DB) {\n"
                + "  query := fmt.Sprintf(\"select * from users where name = '%s'\", name)\n"
                + "  db.Query(query)\n"
                + "}\n").getBytes(StandardCharsets.UTF_8);

        assertTrue(quickSqlScanHint("handler.go", handlerGo));
    }

    @Test
    void quickSqlScanHint_keepsGoCommandInjectionCandidate() {
        byte[] handlerGo = ("package demo\n"
                + "import \"net/http\"\n"
                + "import \"os/exec\"\n"
                + "func ping(r *http.Request) {\n"
                + "  host := r.URL.Query().Get(\"host\")\n"
                + "  exec.Command(\"sh\", \"-c\", \"ping -c 1 \" + host).Run()\n"
                + "}\n").getBytes(StandardCharsets.UTF_8);

        assertTrue(quickSqlScanHint("handler.go", handlerGo));
    }

    @Test
    void quickSqlScanHint_keepsGoPathTraversalCandidate() {
        byte[] handlerGo = ("package demo\n"
                + "import \"net/http\"\n"
                + "import \"os\"\n"
                + "func download(r *http.Request) {\n"
                + "  file := r.URL.Query().Get(\"file\")\n"
                + "  os.ReadFile(file)\n"
                + "}\n").getBytes(StandardCharsets.UTF_8);

        assertTrue(quickSqlScanHint("handler.go", handlerGo));
    }

    @Test
    void quickSqlScanHint_keepsGoSsrfCandidate() {
        byte[] handlerGo = ("package demo\n"
                + "import \"net/http\"\n"
                + "func proxy(r *http.Request) {\n"
                + "  target := r.URL.Query().Get(\"url\")\n"
                + "  http.Get(target)\n"
                + "}\n").getBytes(StandardCharsets.UTF_8);

        assertTrue(quickSqlScanHint("handler.go", handlerGo));
    }

    @Test
    void quickSqlScanHint_keepsGoInsecureTlsCandidate() {
        byte[] handlerGo = ("package demo\n"
                + "import \"crypto/tls\"\n"
                + "func client() {\n"
                + "  _ = &tls.Config{InsecureSkipVerify: true}\n"
                + "}\n").getBytes(StandardCharsets.UTF_8);

        assertTrue(quickSqlScanHint("handler.go", handlerGo));
    }

    @Test
    void quickSqlScanHint_keepsGoHardcodedCredentialCandidate() {
        byte[] handlerGo = ("package demo\n"
                + "func config() {\n"
                + "  dbPassword := \"prod-db-password-2026\"\n"
                + "  _ = dbPassword\n"
                + "}\n").getBytes(StandardCharsets.UTF_8);

        assertTrue(quickSqlScanHint("config.go", handlerGo));
    }

    @Test
    void quickSqlScanHint_keepsGoWeakCryptoCandidate() {
        byte[] handlerGo = ("package demo\n"
                + "import \"crypto/md5\"\n"
                + "func checksum(input []byte) []byte {\n"
                + "  sum := md5.Sum(input)\n"
                + "  return sum[:]\n"
                + "}\n").getBytes(StandardCharsets.UTF_8);

        assertTrue(quickSqlScanHint("crypto.go", handlerGo));
    }

    @Test
    void quickSqlScanHint_keepsGoWeakRandomCandidate() {
        byte[] handlerGo = ("package demo\n"
                + "import \"math/rand\"\n"
                + "func token() int64 {\n"
                + "  sessionToken := rand.Int63()\n"
                + "  return sessionToken\n"
                + "}\n").getBytes(StandardCharsets.UTF_8);

        assertTrue(quickSqlScanHint("token.go", handlerGo));
    }

    @Test
    void quickSqlScanHint_keepsGoJwtAuthBypassCandidate() {
        byte[] handlerGo = ("package demo\n"
                + "import \"github.com/golang-jwt/jwt/v4\"\n"
                + "func verify(tokenString string, secret []byte) (*jwt.Token, error) {\n"
                + "  return jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {\n"
                + "    return secret, nil\n"
                + "  })\n"
                + "}\n").getBytes(StandardCharsets.UTF_8);

        assertTrue(quickSqlScanHint("auth.go", handlerGo));
    }

    @Test
    void quickSqlScanHint_keepsGoAuthMiddlewareBypassCandidate() {
        byte[] handlerGo = ("package demo\n"
                + "func Auth(next http.Handler) http.Handler {\n"
                + "  return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"
                + "    if r.Header.Get(\"Authorization\") == \"\" {\n"
                + "      http.Error(w, \"unauthorized\", http.StatusUnauthorized)\n"
                + "    }\n"
                + "    next.ServeHTTP(w, r)\n"
                + "  })\n"
                + "}\n").getBytes(StandardCharsets.UTF_8);

        assertTrue(quickSqlScanHint("middleware.go", handlerGo));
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

    @Test
    void quickSqlScanHint_scansBeyondLegacy64KiBBoundary() {
        byte[] source = ("//" + repeat('a', 70 * 1024) + "\n"
                + "return \"select * from user order by \" + sort;\n")
                .getBytes(StandardCharsets.UTF_8);

        assertTrue(quickSqlScanHint("demo/LateSqlProvider.java", source));
        assertTrue(containsAscii(source, " order by ".getBytes(StandardCharsets.US_ASCII)));
    }

    @Test
    void scanAndCollectDetailed_detectsJavaSourceSinkBeyond64KiB() throws Exception {
        ArtifactSimpleDetectorScanService service = detectorService(new ClassDecompileCacheService(256L));
        prepareProject(true);
        Path dir = Files.createDirectories(tempDir.resolve("late-java"));
        String source = "//" + repeat('a', 70 * 1024) + "\n"
                + "class LateCommand {\n"
                + "  void run(javax.servlet.http.HttpServletRequest request) throws Exception {\n"
                + "    String command = request.getParameter(\"command\");\n"
                + "    Runtime.getRuntime().exec(command);\n"
                + "  }\n"
                + "}\n";
        Files.write(dir.resolve("LateCommand.java"), source.getBytes(StandardCharsets.UTF_8));

        List<VulnerabilityDTO> sink = new ArrayList<VulnerabilityDTO>();
        ArtifactDetectorScanResult result = service.scanAndCollectDetailed(
                scanContext(), dir, IncrementalScanPlan.fullScan("test"), sink);

        assertEquals(1, result.getFindingCount());
        assertEquals(1, result.getScannedEntryCount());
        assertEquals(1, result.getSourceEntryCount());
        assertEquals("COMMAND_INJECTION", sink.get(0).getType());
    }

    @Test
    void scanAndCollectDetailed_supportsUtf8BomAndGb18030() throws Exception {
        ArtifactSimpleDetectorScanService service = detectorService(new ClassDecompileCacheService(256L));
        prepareProject(true);
        Path dir = Files.createDirectories(tempDir.resolve("encoded-java"));
        String vulnerable = "class EncodedCommand {\n"
                + "  void run(javax.servlet.http.HttpServletRequest request) throws Exception {\n"
                + "    String command = request.getParameter(\"command\");\n"
                + "    Runtime.getRuntime().exec(command);\n"
                + "  }\n"
                + "}\n";
        byte[] utf8 = vulnerable.getBytes(StandardCharsets.UTF_8);
        byte[] withBom = new byte[utf8.length + 3];
        withBom[0] = (byte) 0xEF;
        withBom[1] = (byte) 0xBB;
        withBom[2] = (byte) 0xBF;
        System.arraycopy(utf8, 0, withBom, 3, utf8.length);
        Files.write(dir.resolve("BomCommand.java"), withBom);
        Files.write(dir.resolve("GbCommand.java"),
                ("// 企业中文源码\n" + vulnerable).getBytes(Charset.forName("GB18030")));

        List<VulnerabilityDTO> sink = new ArrayList<VulnerabilityDTO>();
        ArtifactDetectorScanResult result = service.scanAndCollectDetailed(
                scanContext(), dir, IncrementalScanPlan.fullScan("test"), sink);

        assertEquals(2, result.getFindingCount());
        assertEquals(Integer.valueOf(1), result.getDecodedByCharset().get("UTF-8-BOM"));
        assertEquals(Integer.valueOf(1), result.getDecodedByCharset().get("GB18030"));
        assertTrue(result.getWarnings().isEmpty());
    }

    @Test
    void scanAndCollectDetailed_warnsWhenSourceCannotBeDecoded() throws Exception {
        ArtifactSimpleDetectorScanService service = detectorService(new ClassDecompileCacheService(256L));
        prepareProject(true);
        Path dir = Files.createDirectories(tempDir.resolve("invalid-encoding"));
        Files.write(dir.resolve("Broken.java"), new byte[] {(byte) 0xFF, 0x00});

        ArtifactDetectorScanResult result = service.scanAndCollectDetailed(
                scanContext(), dir, IncrementalScanPlan.fullScan("test"),
                new ArrayList<VulnerabilityDTO>());

        assertEquals(Integer.valueOf(1), result.getSkippedByReason().get("decodeFailed"));
        assertEquals(1, result.getWarnings().size());
        assertEquals("ARTIFACT_SOURCE_DECODE_FAILED", result.getWarnings().get(0).getCode());
    }

    @Test
    void scanAndCollectDetailed_decompilesClassOnlyEntry() throws Exception {
        ClassDecompileCacheService decompiler = new ClassDecompileCacheService(256L) {
            @Override
            protected String doDecompile(byte[] classBytes, String entryName) {
                return "class DecompiledCommand {\n"
                        + "  void run(javax.servlet.http.HttpServletRequest request) throws Exception {\n"
                        + "    String command = request.getParameter(\"command\");\n"
                        + "    Runtime.getRuntime().exec(command);\n"
                        + "  }\n"
                        + "}\n";
            }
        };
        ArtifactSimpleDetectorScanService service = detectorService(decompiler);
        prepareProject(true);
        Path dir = Files.createDirectories(tempDir.resolve("class-only/demo"));
        Files.write(dir.resolve("DecompiledCommand.class"), new byte[] {0x01, 0x02, 0x03});

        List<VulnerabilityDTO> sink = new ArrayList<VulnerabilityDTO>();
        ArtifactDetectorScanResult result = service.scanAndCollectDetailed(
                scanContext(), tempDir.resolve("class-only"),
                IncrementalScanPlan.fullScan("test"), sink);

        assertEquals(1, result.getFindingCount());
        assertEquals(1, result.getDecompiledClassEntryCount());
        assertEquals(1, result.getScannedEntryCount());
        assertEquals("COMMAND_INJECTION", sink.get(0).getType());
    }

    @Test
    void scanAndCollectDetailed_warnsWhenClassOnlyEntryCannotBeDecompiled() throws Exception {
        ClassDecompileCacheService decompiler = new ClassDecompileCacheService(256L) {
            @Override
            protected String doDecompile(byte[] classBytes, String entryName) {
                return "// 反编译失败: invalid class";
            }
        };
        ArtifactSimpleDetectorScanService service = detectorService(decompiler);
        prepareProject(true);
        Path dir = Files.createDirectories(tempDir.resolve("broken-class"));
        Files.write(dir.resolve("Broken.class"), new byte[] {0x01});

        ArtifactDetectorScanResult result = service.scanAndCollectDetailed(
                scanContext(), dir, IncrementalScanPlan.fullScan("test"),
                new ArrayList<VulnerabilityDTO>());

        assertEquals(Integer.valueOf(1), result.getSkippedByReason().get("decompileFailed"));
        assertEquals("ARTIFACT_CLASS_DECOMPILE_FAILED", result.getWarnings().get(0).getCode());
    }

    @Test
    void scanAndCollectDetailed_prefersSourceOverMatchingClass() throws Exception {
        final java.util.concurrent.atomic.AtomicInteger decompileCalls =
                new java.util.concurrent.atomic.AtomicInteger();
        ClassDecompileCacheService decompiler = new ClassDecompileCacheService(256L) {
            @Override
            protected String doDecompile(byte[] classBytes, String entryName) {
                decompileCalls.incrementAndGet();
                return "class ShouldNotBeUsed {}";
            }
        };
        ArtifactSimpleDetectorScanService service = detectorService(decompiler);
        prepareProject(true);
        Path root = Files.createDirectories(tempDir.resolve("mixed-source-class"));
        Path demo = Files.createDirectories(root.resolve("demo"));
        Files.write(demo.resolve("Same.java"),
                "package demo; class Same {}\n".getBytes(StandardCharsets.UTF_8));
        Files.write(demo.resolve("Same.class"), new byte[] {0x01, 0x02});

        ArtifactDetectorScanResult result = service.scanAndCollectDetailed(
                scanContext(), root, IncrementalScanPlan.fullScan("test"),
                new ArrayList<VulnerabilityDTO>());

        assertEquals(0, decompileCalls.get());
        assertEquals(1, result.getSourceEntryCount());
        assertEquals(Integer.valueOf(1), result.getSkippedByReason().get("classShadowedBySource"));
    }

    @Test
    void scanAndCollectDetailed_dispatchesAllDeclaredArtifactLanguages() throws Exception {
        ArtifactSimpleDetectorScanService service = detectorService(new ClassDecompileCacheService(256L));
        prepareProject(true);
        Path dir = Files.createDirectories(tempDir.resolve("capabilities"));
        Files.write(dir.resolve("safe.py"), "print('safe')\n".getBytes(StandardCharsets.UTF_8));
        Files.write(dir.resolve("safe.ts"), "const safe = 'value';\n".getBytes(StandardCharsets.UTF_8));

        ArtifactDetectorScanResult result = service.scanAndCollectDetailed(
                scanContext(), dir, IncrementalScanPlan.fullScan("test"),
                new ArrayList<VulnerabilityDTO>());

        assertEquals(2, result.getCandidateEntryCount());
        assertEquals(2, result.getScannedEntryCount());
        assertFalse(result.getSkippedByReason().containsKey("noDetectorCapability"));
    }

    @Test
    void scanAndCollectDetailed_skipsTextThatExceedsConfiguredLimit() throws Exception {
        ArtifactSimpleDetectorScanService service = detectorService(new ClassDecompileCacheService(256L));
        prepareProject(true);
        Path dir = Files.createDirectories(tempDir.resolve("text-limit"));
        Files.write(dir.resolve("HugeMapper.xml"),
                ("<mapper>\n" + repeat('a', 256)
                        + "\n<select>select * from demo order by ${sort}</select>\n</mapper>\n")
                        .getBytes(StandardCharsets.UTF_8));

        List<VulnerabilityDTO> sink = new ArrayList<VulnerabilityDTO>();
        ArtifactDetectorScanResult result = service.scanAndCollectDetailed(
                scanContext(), dir, IncrementalScanPlan.fullScan("test"), sink, 1024L, 1024L, 32L);

        assertEquals(0, result.getFindingCount());
        assertEquals(Integer.valueOf(1), result.getSkippedByReason().get("textSizeLimitExceeded"));
        assertTrue(result.getWarnings().stream()
                .anyMatch(warning -> "ARTIFACT_TEXT_SIZE_LIMIT_EXCEEDED".equals(warning.getCode())));
        assertTrue(sink.isEmpty());
    }

    /**
     * 内存优化阶段 2：预防性「内存压力跳过」已移除。
     *
     * <p>原行为：内存水位过阈值时整包跳过扫描并记 {@code memoryPressure}，
     * 属于静默漏报（且判据含未回收垃圾，G1 下极易误判）。
     * 改为两遍流式后峰值堆与制品体积解耦，不再需要预防性放弃扫描。
     *
     * <p>本用例锁定新契约：即便把内存护栏阈值调到必然触发的程度，
     * <b>文件仍然会被完整扫描</b>，不得出现 {@code memoryPressure} 跳过。
     */
    @Test
    void scanAndCollectDetailed_stillScansWhenMemoryGuardConfiguredAggressively() throws Exception {
        ArtifactSimpleDetectorScanService service = detectorService(new ClassDecompileCacheService(256L));
        ReflectionTestUtils.setField(service, "detectorMemoryGuardEnabled", true);
        ReflectionTestUtils.setField(service, "detectorMemoryPressureThreshold", 0.0000001D);
        Path dir = Files.createDirectories(tempDir.resolve("memory-pressure"));
        Files.write(dir.resolve("Safe.java"),
                "class Safe { String ok() { return \"ok\"; } }\n".getBytes(StandardCharsets.UTF_8));

        ArtifactDetectorScanResult result = service.scanAndCollectDetailed(
                scanContext(), dir, IncrementalScanPlan.fullScan("test"),
                new ArrayList<VulnerabilityDTO>());

        // 安全代码，无发现
        assertEquals(0, result.getFindingCount());
        // 关键：不得因内存护栏而跳过
        assertNull(result.getSkippedByReason().get("memoryPressure"),
                "内存护栏不得再导致静默跳过（漏报）");
        assertTrue(result.getWarnings().stream()
                        .noneMatch(warning -> "ARTIFACT_DETECTOR_MEMORY_PRESSURE".equals(warning.getCode())),
                "不应再产生内存压力降级告警");
        // 文件确实被扫描到了
        assertEquals(1, result.getScannedEntryCount(), "文件应被完整扫描");
    }

    private ArtifactSimpleDetectorScanService detectorService(ClassDecompileCacheService decompiler) {
        return new ArtifactSimpleDetectorScanService(
                new SimpleAuditEngine(),
                envVariableService,
                componentIgnoreRuleService,
                projectConfigRepository,
                new CallGraphRuntimeConfig(2, "full"),
                new IncrementalSastFilter(),
                decompiler,
                ScanStageExecutorService.direct());
    }

    private void prepareProject(boolean dependencies) {
        when(envVariableService.getValueAsList("Unzip_file_blackList"))
                .thenReturn(Collections.<String>emptyList());
        when(projectConfigRepository.findByProjectId(34L)).thenReturn(projectConfig(dependencies));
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

    private ScanExecutionContext goScanContext() {
        return ScanExecutionContext.builder()
                .projectId(34L)
                .taskId(99L)
                .engine("INTERNAL")
                .language("go")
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
        config.setScanComponentVulnerabilities(scanDependencies);
        config.setAnalyzeDependencyCode(scanDependencies);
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

    private String repeat(char ch, int count) {
        char[] chars = new char[count];
        Arrays.fill(chars, ch);
        return new String(chars);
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
