package com.codeaudit.code_audit_backend.audit.ai.codestore;

import com.codeaudit.code_audit_backend.entity.CodeStoreImportState;
import com.codeaudit.code_audit_backend.entity.CodeStoreMethodBlock;
import com.codeaudit.code_audit_backend.entity.CodeStoreSourceFile;
import com.codeaudit.code_audit_backend.repository.CodeStoreImportStateRepository;
import com.codeaudit.code_audit_backend.repository.CodeStoreMethodBlockRepository;
import com.codeaudit.code_audit_backend.repository.CodeStoreSourceFileRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.ArgumentCaptor;
import org.springframework.test.util.ReflectionTestUtils;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * v2.1 导入器行为测试:真实临时 zip + mock 仓库 + mock blob 后端。
 * 覆盖:Java/Go 方法块产出(variant 共享 content_key)、三级幂等两级、护栏 FAILED、状态落库。
 */
class ArtifactContentImporterTest {

    @TempDir
    Path tempDir;

    private CodeStoreSourceFileRepository sourceFileRepository;
    private CodeStoreMethodBlockRepository methodBlockRepository;
    private CodeStoreImportStateRepository importStateRepository;
    private ContentBlobStore blobs;
    private ContentBlobStoreFactory factory;
    private ArtifactContentImporter importer;

    private final AtomicLong idSeq = new AtomicLong(1);

    @BeforeEach
    void setUp() {
        sourceFileRepository = mock(CodeStoreSourceFileRepository.class);
        methodBlockRepository = mock(CodeStoreMethodBlockRepository.class);
        importStateRepository = mock(CodeStoreImportStateRepository.class);
        blobs = mock(ContentBlobStore.class);
        factory = mock(ContentBlobStoreFactory.class);
        when(factory.active()).thenReturn(blobs);
        when(blobs.backend()).thenReturn("file");
        // blob 桩:putText 返回内容 sha,contains 恒 false(走全量 put 路径)
        when(blobs.putText(anyLong(), anyString()))
                .thenAnswer(inv -> SignatureKeys.sha256Hex(inv.getArgument(1)));
        when(blobs.containsText(anyLong(), anyString())).thenReturn(false);

        importer = new ArtifactContentImporter(sourceFileRepository, methodBlockRepository,
                importStateRepository, factory);
        ReflectionTestUtils.setField(importer, "uploadFilePath", tempDir.toString());
        ReflectionTestUtils.setField(importer, "fileSizeCap", 1024 * 1024L);
        ReflectionTestUtils.setField(importer, "maxBlocksPerFile", 5000);
        ReflectionTestUtils.setField(importer, "maxBlocksPerProject", 2_000_000L);
        ReflectionTestUtils.setField(importer, "maxEntries", 200000);
        ReflectionTestUtils.setField(importer, "maxVersions", 2);

        when(sourceFileRepository.findByProjectIdAndFileUuidAndPath(anyLong(), anyString(), anyString()))
                .thenAnswer(inv -> {
                    CodeStoreSourceFile row = new CodeStoreSourceFile();
                    row.setId(idSeq.getAndIncrement());
                    row.setProjectId(inv.getArgument(0));
                    row.setFileUuid(inv.getArgument(1));
                    row.setPath(inv.getArgument(2));
                    return Optional.of(row);
                });
        when(sourceFileRepository.save(any(CodeStoreSourceFile.class)))
                .thenAnswer(inv -> inv.getArgument(0));
        when(methodBlockRepository.findByProjectIdAndFileUuidAndEntryPath(anyLong(), anyString(), anyString()))
                .thenReturn(new ArrayList<>());
        when(importStateRepository.findById(anyLong())).thenReturn(Optional.empty());
        when(sourceFileRepository.findRecentFileUuids(anyLong())).thenReturn(new ArrayList<>());
    }

    private Path writeZip(String fileName) throws Exception {
        Path artifact = tempDir.resolve(fileName);
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(artifact))) {
            put(zos, "src/main/java/com/x/util/OrderUtil.java",
                    ("package com.x.util;\npublic final class OrderUtil {\n"
                            + "  public String pick(String orderBy, boolean isDesc) {\n"
                            + "    return orderBy;\n  }\n}\n").getBytes(StandardCharsets.UTF_8));
            put(zos, "go.mod", "module github.com/x/demo\n\ngo 1.21\n".getBytes(StandardCharsets.UTF_8));
            put(zos, "internal/service/user.go",
                    ("package service\n\n"
                            + "func (u *UserService) Query(name string) (string, error) {\n"
                            + "\treturn name, nil\n}\n\n"
                            + "func DoWork() {}\n").getBytes(StandardCharsets.UTF_8));
            put(zos, "config/app.xml", "<a/>".getBytes(StandardCharsets.UTF_8));
        }
        return artifact;
    }

    private static void put(ZipOutputStream zos, String name, byte[] bytes) throws Exception {
        zos.putNextEntry(new ZipEntry(name));
        zos.write(bytes);
        zos.closeEntry();
    }

    @Test
    void importProject_producesIndexedBlocksSharingContentKey() throws Exception {
        writeZip("artifact.zip");
        ArtifactContentImporter.ImportResult result = importer.importProject(1L, "artifact.zip");

        assertEquals(CodeStoreImportState.STATUS_READY, result.getStatus());
        assertEquals("file", result.getBlobBackend());
        assertTrue(result.getBlockCount() > 0);

        @SuppressWarnings("unchecked")
        ArgumentCaptor<List<CodeStoreMethodBlock>> blocksCaptor =
                ArgumentCaptor.forClass((Class) List.class);
        verify(methodBlockRepository, org.mockito.Mockito.atLeastOnce()).saveAll(blocksCaptor.capture());
        List<CodeStoreMethodBlock> allBlocks = new ArrayList<>();
        blocksCaptor.getAllValues().forEach(allBlocks::addAll);

        // Java:canonical+variants 存在,且同方法各行共享同一 content_key
        List<CodeStoreMethodBlock> javaBlocks = new ArrayList<>();
        for (CodeStoreMethodBlock b : allBlocks) {
            if ("java".equals(b.getLanguage()) && b.getSignature().contains("pick")) {
                javaBlocks.add(b);
            }
        }
        assertTrue(javaBlocks.size() >= 2, "pick 应产出 canonical+variant 多行: " + javaBlocks.size());
        String sharedKey = javaBlocks.get(0).getContentKey();
        assertNotNull(sharedKey);
        assertEquals(64, sharedKey.length());
        for (CodeStoreMethodBlock b : javaBlocks) {
            assertEquals(sharedKey, b.getContentKey(), "variant 行必须共享 content_key");
        }

        // Go:canonical 签名(含 module 路径)与包级函数
        assertTrue(allBlocks.stream().anyMatch(b ->
                        "go:github.com/x/demo/internal/service#UserService.Query".equals(b.getSignature())),
                "应产出 Go canonical 签名");
        assertTrue(allBlocks.stream().anyMatch(b ->
                        "go:github.com/x/demo/internal/service#DoWork".equals(b.getSignature())),
                "应产出 Go 包级函数签名");

        // blob 被写入过(方法体正文 putText)
        verify(blobs, org.mockito.Mockito.atLeastOnce()).putText(eq(1L), anyString());

        // 状态 READY + blob_backend 落库
        ArgumentCaptor<CodeStoreImportState> stateCaptor = ArgumentCaptor.forClass(CodeStoreImportState.class);
        verify(importStateRepository, org.mockito.Mockito.atLeastOnce()).save(stateCaptor.capture());
        assertTrue(stateCaptor.getAllValues().stream().anyMatch(s ->
                CodeStoreImportState.STATUS_READY.equals(s.getStatus()) && "file".equals(s.getBlobBackend())));
    }

    @Test
    void importProject_csharpEntryProducesMethodBlocksAlignedWithWorkerLogicalId() throws Exception {
        // 2026-11-14 sitecms 车次：.cs 此前走 other 文件级（block_count=0，补码全线 0 命中）
        Path artifact = tempDir.resolve("csharp.zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(artifact))) {
            put(zos, "src/SSCMS.Web/Controllers/Admin/SitesTablesController.RemoveCache.cs", (
                    "using System.Threading.Tasks;\n"
                            + "namespace SSCMS.Web.Controllers.Admin\n{\n"
                            + "    public partial class SitesTablesController\n    {\n"
                            + "        [HttpPost, Route(\"settings/sitesTables/{tableName}/actions/removeCache\")]\n"
                            + "        public async Task<ActionResult<GetColumnsResult>> RemoveCache(string tableName)\n"
                            + "        {\n"
                            + "            return await _databaseManager.GetCount(tableName);\n"
                            + "        }\n"
                            + "    }\n}\n").getBytes(StandardCharsets.UTF_8));
        }

        ArtifactContentImporter.ImportResult result = importer.importProject(7L, "csharp.zip");
        assertEquals(CodeStoreImportState.STATUS_READY, result.getStatus());
        assertTrue(result.getBlockCount() > 0, "C# 条目应产出方法块");

        @SuppressWarnings("unchecked")
        ArgumentCaptor<List<CodeStoreMethodBlock>> blocksCaptor =
                ArgumentCaptor.forClass((Class) List.class);
        verify(methodBlockRepository, org.mockito.Mockito.atLeastOnce()).saveAll(blocksCaptor.capture());
        List<CodeStoreMethodBlock> allBlocks = new ArrayList<>();
        blocksCaptor.getAllValues().forEach(allBlocks::addAll);

        List<CodeStoreMethodBlock> removeCache = new ArrayList<>();
        for (CodeStoreMethodBlock b : allBlocks) {
            if ("csharp".equals(b.getLanguage()) && "SitesTablesController".equals(b.getOwnerName())) {
                removeCache.add(b);
            }
        }
        assertTrue(removeCache.size() >= 2, "RemoveCache 应产出 canonical+variant 多行: " + removeCache.size());
        assertTrue(removeCache.stream().anyMatch(b -> b.getSignature().equals(
                        "csharp:src/SSCMS.Web/Controllers/Admin/SitesTablesController.RemoveCache.cs"
                                + "#SitesTablesController.RemoveCache")),
                "canonical 键应与 worker logicalId 权威形态一致: "
                        + removeCache.stream().map(CodeStoreMethodBlock::getSignature).collect(java.util.stream.Collectors.toList()));
        assertTrue(removeCache.stream().anyMatch(b -> "SitesTablesController.RemoveCache".equals(b.getSignature())),
                "裸 Type.Method variant 应存在");
        for (CodeStoreMethodBlock b : removeCache) {
            assertNotNull(b.getStartLine());
            assertNotNull(b.getEndLine());
            assertTrue(b.getEndLine() >= b.getStartLine());
        }
        // 源文件行以 csharp 语言码落库
        verify(sourceFileRepository, org.mockito.Mockito.atLeastOnce())
                .save(org.mockito.ArgumentMatchers.argThat(f ->
                        "csharp".equals(f.getLanguage())
                                && f.getPath().endsWith("SitesTablesController.RemoveCache.cs")));
    }

    @Test
    void importProject_skipsWhenSameArtifactReady() throws Exception {
        writeZip("artifact.zip");
        CodeStoreImportState ready = new CodeStoreImportState();
        ready.setProjectId(1L);
        ready.setFileUuid("artifact.zip");
        ready.setArtifactSha256("different-sha"); // sha 不同不得短路
        ready.setStatus(CodeStoreImportState.STATUS_READY);
        when(importStateRepository.findById(1L)).thenReturn(Optional.of(ready));

        ArtifactContentImporter.ImportResult result = importer.importProject(1L, "artifact.zip");
        assertFalse(result.isSkipped(), "sha 不同不得短路");
    }

    @Test
    void importProject_skipsBlockRewriteWhenFileShaUnchanged() throws Exception {
        writeZip("artifact.zip");
        String goContent = "package service\n\n"
                + "func (u *UserService) Query(name string) (string, error) {\n"
                + "\treturn name, nil\n}\n\n"
                + "func DoWork() {}\n";
        when(sourceFileRepository.findByProjectIdAndFileUuidAndPath(eq(1L), eq("artifact.zip"),
                eq("internal/service/user.go")))
                .thenAnswer(inv -> {
                    CodeStoreSourceFile row = new CodeStoreSourceFile();
                    row.setId(idSeq.getAndIncrement());
                    row.setProjectId(1L);
                    row.setFileUuid("artifact.zip");
                    row.setPath("internal/service/user.go");
                    row.setPathHash(SignatureKeys.sha256Hex("internal/service/user.go"));
                    row.setLanguage("go");
                    row.setSha256(SignatureKeys.sha256Hex(goContent));
                    return Optional.of(row);
                });
        when(methodBlockRepository.findByProjectIdAndFileUuidAndEntryPath(eq(1L), eq("artifact.zip"),
                eq("internal/service/user.go")))
                .thenReturn(java.util.Collections.singletonList(new CodeStoreMethodBlock()));

        importer.importProject(1L, "artifact.zip");

        verify(methodBlockRepository, never())
                .deleteByProjectIdAndFileUuidAndEntryPath(eq(1L), eq("artifact.zip"),
                        eq("internal/service/user.go"));
    }

    @Test
    void importProject_failsWhenBlockCapExceeded() throws Exception {
        writeZip("artifact.zip");
        ReflectionTestUtils.setField(importer, "maxBlocksPerProject", 1L);

        ArtifactContentImporter.ImportResult result = importer.importProject(1L, "artifact.zip");
        assertEquals(CodeStoreImportState.STATUS_FAILED, result.getStatus());
        assertTrue(result.getMessage().contains("max-blocks-per-project"));
    }

    @Test
    void importProject_phpAndPythonEntriesProduceMethodBlocksAlignedWithWorkerLogicalId() throws Exception {
        // PHP / Python 条目此前同样只走 other 文件级：帧签名在内容库里查不到任何方法块
        Path artifact = tempDir.resolve("scripts.zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(artifact))) {
            put(zos, "app/Services/OrderService.php", ("<?php\n"                                   // 1
                    + "namespace App\\Services;\n"                                                 // 2
                    + "\n"                                                                          // 3
                    + "class OrderService {\n"                                                     // 4
                    + "    /** 订单合计 */\n"                                                        // 5
                    + "    public function total($id)\n"                                           // 6
                    + "    {\n"                                                                     // 7
                    + "        return $id;\n"                                                      // 8
                    + "    }\n"                                                                     // 9
                    + "}\n"                                                                         // 10
                    + "function get_user_by_id($id) { return $id; }\n").getBytes(StandardCharsets.UTF_8)); // 11
            put(zos, "users/views.py", ("import os\n"                                               // 1
                    + "\n"                                                                          // 2
                    + "\n"                                                                          // 3
                    + "class UserService:\n"                                                       // 4
                    + "    def query(self, uid):\n"                                                // 5
                    + "        return uid\n"                                                       // 6
                    + "\n"                                                                          // 7
                    + "def load_user(uid):\n"                                                      // 8
                    + "    return uid\n").getBytes(StandardCharsets.UTF_8));                       // 9
        }

        ArtifactContentImporter.ImportResult result = importer.importProject(9L, "scripts.zip");
        assertEquals(CodeStoreImportState.STATUS_READY, result.getStatus());
        assertTrue(result.getBlockCount() > 0, "PHP / Python 条目应产出方法块");

        @SuppressWarnings("unchecked")
        ArgumentCaptor<List<CodeStoreMethodBlock>> blocksCaptor =
                ArgumentCaptor.forClass((Class) List.class);
        verify(methodBlockRepository, org.mockito.Mockito.atLeastOnce()).saveAll(blocksCaptor.capture());
        List<CodeStoreMethodBlock> allBlocks = new ArrayList<>();
        blocksCaptor.getAllValues().forEach(allBlocks::addAll);

        // PHP：canonical 与 worker logicalId 一致；块自上方文档注释起（声明行在块范围内）
        CodeStoreMethodBlock total = bySignature(allBlocks, "php:app/Services/OrderService.php#total");
        assertNotNull(total, "PHP 方法 canonical 键应落库");
        assertEquals("php", total.getLanguage());
        assertEquals(CodeStoreMethodBlock.KIND_CANONICAL, total.getSignatureKind());
        assertEquals("OrderService", total.getOwnerName());
        assertEquals(Integer.valueOf(5), total.getStartLine());
        assertEquals(Integer.valueOf(9), total.getEndLine());
        // 类限定量态（worker 的另一种 logicalId 形态）与行号量态共享同一正文
        CodeStoreMethodBlock qualified = bySignature(allBlocks,
                "php:app/Services/OrderService.php#OrderService::total");
        assertEquals(total.getContentKey(), qualified.getContentKey());
        assertEquals(CodeStoreMethodBlock.KIND_VARIANT, qualified.getSignatureKind());
        assertEquals(total.getContentKey(),
                bySignature(allBlocks, "php:app/Services/OrderService.php#total#6").getContentKey());
        CodeStoreMethodBlock function = bySignature(allBlocks, "php:app/Services/OrderService.php#get_user_by_id");
        assertNotNull(function, "顶层函数 canonical 键应落库");
        org.junit.jupiter.api.Assertions.assertNull(function.getOwnerName());
        assertEquals(Integer.valueOf(11), function.getStartLine());

        // Python：canonical 与 worker logicalId（python:相对路径#Class.method）一致，末段名为 variant
        CodeStoreMethodBlock query = bySignature(allBlocks, "python:users/views.py#UserService.query");
        assertNotNull(query, "Python 方法 canonical 键应落库");
        assertEquals("python", query.getLanguage());
        assertEquals(CodeStoreMethodBlock.KIND_CANONICAL, query.getSignatureKind());
        assertEquals("UserService", query.getOwnerName());
        assertEquals(Integer.valueOf(5), query.getStartLine());
        assertEquals(Integer.valueOf(6), query.getEndLine());
        assertEquals(query.getContentKey(),
                bySignature(allBlocks, "python:users/views.py#query").getContentKey());
        CodeStoreMethodBlock loadUser = bySignature(allBlocks, "python:users/views.py#load_user");
        assertNotNull(loadUser, "模块级函数 canonical 键应落库");
        assertEquals(Integer.valueOf(8), loadUser.getStartLine());

        // 源文件行以各自语言码落库
        verify(sourceFileRepository, org.mockito.Mockito.atLeastOnce())
                .save(org.mockito.ArgumentMatchers.argThat(f ->
                        "php".equals(f.getLanguage()) && f.getPath().endsWith("OrderService.php")));
        verify(sourceFileRepository, org.mockito.Mockito.atLeastOnce())
                .save(org.mockito.ArgumentMatchers.argThat(f ->
                        "python".equals(f.getLanguage()) && f.getPath().endsWith("views.py")));
    }

    private static CodeStoreMethodBlock bySignature(List<CodeStoreMethodBlock> blocks, String signature) {
        for (CodeStoreMethodBlock block : blocks) {
            if (signature.equals(block.getSignature())) {
                return block;
            }
        }
        return null;
    }

    @Test
    void importProject_failsWhenArtifactMissing() {
        ArtifactContentImporter.ImportResult result = importer.importProject(1L, "no-such-file.zip");
        assertEquals(CodeStoreImportState.STATUS_FAILED, result.getStatus());
        verify(importStateRepository).save(any(CodeStoreImportState.class));
    }
}
