package com.codeaudit.code_audit_backend.audit.ai.skill.chatctx;

import com.codeaudit.code_audit_backend.component.ComponentScanQueryService;
import com.codeaudit.code_audit_backend.component.MavenPomResolver;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.when;

/**
 * dependencies 数据域回退链路：本地父 POM/BOM 版本解析（Nexus/Central 由 resolver 承担，
 * 测试用 mock 断网，验证 scanRoot 装配与版本口径统计）。
 */
@ExtendWith(MockitoExtension.class)
class DependenciesContextProviderTest {

    @TempDir
    Path uploads;

    @Mock
    private ComponentScanQueryService componentScanQueryService;
    @Mock
    private ProjectConfigService projectConfigService;
    @Mock
    private MavenPomResolver mavenPomResolver;

    private DependenciesContextProvider provider;
    private ProjectArtifactLocator locator;

    @BeforeEach
    void setUp() {
        locator = new ProjectArtifactLocator();
        ReflectionTestUtils.setField(locator, "uploadFilePath", uploads.toString());
        // mock 的 maxParentDepth 默认 0 会短路父 POM 合并，须按真实解析链上限打桩
        org.mockito.Mockito.lenient().when(mavenPomResolver.maxParentDepth()).thenReturn(5);
        provider = new DependenciesContextProvider(
                componentScanQueryService, projectConfigService, locator, mavenPomResolver);
    }

    /** dir 制品：父 POM dependencyManagement 补全未声明版本 → 声明/BOM/未声明三分类统计与标注。 */
    @Test
    void manifestFallbackResolvesBomVersionsAndReportsCoverage() throws Exception {
        String parent = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                + "<project xmlns=\"http://maven.apache.org/POM/4.0.0\">"
                + "<dependencyManagement><dependencies>"
                + "<dependency><groupId>org.springframework.boot</groupId>"
                + "<artifactId>spring-boot-starter-web</artifactId><version>2.7.18</version></dependency>"
                + "</dependencies></dependencyManagement>"
                + "</project>";
        String child = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                + "<project xmlns=\"http://maven.apache.org/POM/4.0.0\">"
                + "<parent><groupId>com.example</groupId><artifactId>parent</artifactId>"
                + "<version>1.0.0</version><relativePath>../parent-pom.xml</relativePath></parent>"
                + "<dependencies>"
                + "<dependency><groupId>com.alibaba</groupId><artifactId>fastjson</artifactId>"
                + "<version>1.2.83</version></dependency>"
                + "<dependency><groupId>org.springframework.boot</groupId>"
                + "<artifactId>spring-boot-starter-web</artifactId></dependency>"
                + "<dependency><groupId>com.example</groupId><artifactId>unmanaged</artifactId></dependency>"
                + "</dependencies>"
                + "</project>";
        Path artifactDir = uploads.resolve("uuid-dir-demo");
        Files.createDirectories(artifactDir.resolve("Vul"));
        Files.write(artifactDir.resolve("parent-pom.xml"), parent.getBytes(StandardCharsets.UTF_8));
        Files.write(artifactDir.resolve("Vul/pom.xml"), child.getBytes(StandardCharsets.UTF_8));

        when(componentScanQueryService.getProjectComponentScan(anyLong(), org.mockito.ArgumentMatchers.any()))
                .thenReturn(null);
        ProjectConfigDTO config = new ProjectConfigDTO();
        config.setFileUuid("uuid-dir-demo");
        when(projectConfigService.getProjectConfigByProjectId(anyLong())).thenReturn(config);

        ProjectContextPiece piece = provider.build(ProjectContextRequest.builder().projectId(61L).message("审计项目依赖").build());

        assertNotNull(piece, "应产出 dependencies 数据段");
        assertEquals("manifest-parse", piece.getDataMap().get("source"));
        assertEquals(1, ((Number) piece.getDataMap().get("declaredCount")).intValue());
        assertEquals(1, ((Number) piece.getDataMap().get("bomResolvedCount")).intValue());
        assertEquals(1, ((Number) piece.getDataMap().get("unresolvedCount")).intValue());
        assertEquals(java.util.Collections.singletonList("com.example:unmanaged"),
                piece.getDataMap().get("unresolvedComponents"));
        assertTrue(piece.getMarkdown().contains("BOM 解析 1"), "口径行应含 BOM 解析计数");
        assertTrue(piece.getMarkdown().contains("2.7.18"), "BOM 补全版本应出现在清单表");
        assertTrue(piece.getMarkdown().contains("未声明"), "未声明条目应有标注");
        assertTrue(piece.getMarkdown().contains("Nexus 私服优先、失败回退 Maven Central"),
                "应交代版本解析通道");
    }

    /** 无制品/无清单 → 返回 null（失败开放，聚合层跳过该域）。 */
    @Test
    void manifestFallbackReturnsNullWithoutArtifact() {
        when(componentScanQueryService.getProjectComponentScan(anyLong(), org.mockito.ArgumentMatchers.any()))
                .thenReturn(null);
        ProjectConfigDTO config = new ProjectConfigDTO();
        config.setFileUuid("no-such-artifact");
        when(projectConfigService.getProjectConfigByProjectId(anyLong())).thenReturn(config);

        assertNull(provider.build(ProjectContextRequest.builder().projectId(61L).message("审计项目依赖").build()));
    }
}
