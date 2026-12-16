package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO;
import com.codeaudit.code_audit_backend.entity.FileInfo;
import com.codeaudit.code_audit_backend.repository.CredentialRepository;
import com.codeaudit.code_audit_backend.service.FileInfoService;
import com.codeaudit.code_audit_backend.service.SvnSourceService;
import com.codeaudit.common.artifact.LocalArtifactStore;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;
import org.springframework.test.util.ReflectionTestUtils;
import org.tmatesoft.svn.core.SVNCommitInfo;
import org.tmatesoft.svn.core.SVNURL;
import org.tmatesoft.svn.core.io.SVNRepository;
import org.tmatesoft.svn.core.io.SVNRepositoryFactory;
import org.tmatesoft.svn.core.io.diff.SVNDeltaGenerator;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.when;

/**
 * SVN 拉取行为测试：SVNKit 本地 file:// 仓库（无网络依赖）验证版本路径列举、
 * trunk 检出打包往返、缓存复用与地址协议防线。
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class SvnSourceServiceImplTest {

    @TempDir
    Path tmp;

    @Mock
    private CredentialRepository credentialRepository;
    @Mock
    private FileInfoService fileInfoService;
    @Mock
    private MultiEcosystemDependencyFetcher dependencyFetcher;

    private SvnSourceServiceImpl service;
    private String repoUrl;
    private Path uploadsDir;

    @BeforeEach
    void setUp() throws Exception {
        // file:// 本地仓库仅测试用：生产默认拒绝（防任意读盘），测试显式打开
        System.setProperty("svn-source.allow-file-url", "true");
        Path repoDir = tmp.resolve("repo");
        SVNRepositoryFactory.createLocalRepository(repoDir.toFile(), true, false);
        repoUrl = repoDir.toUri().toString();
        commitStandardLayout(repoUrl);

        uploadsDir = tmp.resolve("uploads");
        Files.createDirectories(uploadsDir);
        service = new SvnSourceServiceImpl(
                credentialRepository, fileInfoService,
                new LocalArtifactStore(uploadsDir.toString()), dependencyFetcher);
        ReflectionTestUtils.setField(service, "uploadFilePath", uploadsDir.toString());
        ReflectionTestUtils.setField(service, "maxSourceSizeMb", 2048L);
        ReflectionTestUtils.setField(service, "maxZipSizeMb", 1024L);

        // FileInfo 以内存 map 模拟落库（复用短路依赖"按 projectId 读回上次写入"）
        java.util.Map<Long, FileInfo> fileInfoStore = new java.util.concurrent.ConcurrentHashMap<>();
        when(fileInfoService.getFileInfoByProjectId(anyLong()))
                .thenAnswer(invocation -> Optional.ofNullable(fileInfoStore.get(invocation.getArgument(0))));
        org.mockito.Mockito.doAnswer(invocation -> {
            FileInfo saved = invocation.getArgument(0);
            fileInfoStore.put(saved.getProjectId(), saved);
            return saved;
        }).when(fileInfoService).saveFileInfo(any(FileInfo.class));
        when(dependencyFetcher.fetchDependencies(any(Path.class), any(Path.class)))
                .thenReturn(Collections.<DependencyFetchFailureDTO>emptyList());
    }

    @org.junit.jupiter.api.AfterEach
    void tearDown() {
        System.clearProperty("svn-source.allow-file-url");
    }

    @Test
    void listsStandardLayoutVersionPaths() {
        List<String> paths = service.listVersionPaths(repoUrl, null);
        assertTrue(paths.contains("trunk"), "paths=" + paths);
        assertTrue(paths.contains("branches/1.0"), "paths=" + paths);
        assertTrue(paths.contains("tags/v1"), "paths=" + paths);
        assertFalse(paths.contains("trunk/src"), "二级目录不应出现在候选中");
    }

    @Test
    void fetchAndPackageChecksOutTrunkAndZips() throws Exception {
        SvnSourceService.SvnFetchOutcome outcome = service.fetchAndPackage(
                7L, repoUrl, "trunk", null, false, false);
        String packageFilename = outcome.getPackageFilename();
        assertTrue(packageFilename.endsWith(".zip"));
        Path zipPath = uploadsDir.resolve(packageFilename);
        assertTrue(Files.isRegularFile(zipPath));

        try (ZipFile zip = new ZipFile(zipPath.toFile())) {
            assertEquals("trunk-a", readEntry(zip, "a.txt"));
            assertEquals("class Main {}", readEntry(zip, "src/Main.java"));
            assertFalse(zip.getEntry(".svn/entries") != null, ".svn 元数据泄漏进包");
        }
        // 缓存工作副本保留（供依赖口径翻转时离线重打包）
        assertTrue(Files.isDirectory(uploadsDir.resolve(".svn-source-cache/7/work/.svn")));
    }

    @Test
    void reusesPackageWhenNothingChanged() {
        SvnSourceService.SvnFetchOutcome first = service.fetchAndPackage(8L, repoUrl, "trunk", null, false, false);
        SvnSourceService.SvnFetchOutcome second = service.fetchAndPackage(8L, repoUrl, "trunk", null, false, false);
        assertEquals(first.getPackageFilename(), second.getPackageFilename(), "revision 未变应复用包");
    }

    @Test
    void repackagesFromLocalCacheOnDependencyToggle() {
        service.fetchAndPackage(9L, repoUrl, "trunk", null, false, false);
        SvnSourceService.SvnFetchOutcome repackaged = service.repackageFromLocalCache(9L, repoUrl, "trunk", true);
        assertTrue(repackaged.getPackageFilename().endsWith(".zip"));
        assertTrue(Files.isRegularFile(uploadsDir.resolve(repackaged.getPackageFilename())));
    }

    @Test
    void rejectsUnsupportedProtocolsAndBlankUrl() {
        assertThrows(IllegalArgumentException.class,
                () -> service.listVersionPaths("svn+ssh://host/repo", null));
        assertThrows(IllegalArgumentException.class,
                () -> service.listVersionPaths("ftp://host/repo", null));
        assertThrows(IllegalArgumentException.class,
                () -> service.listVersionPaths("", null));
    }

    // ── helpers ────────────────────────────────────────────────────────────

    /** 一次提交建出标准布局：trunk/a.txt、trunk/src/Main.java、branches/1.0/b.txt、tags/v1/c.txt。 */
    private static void commitStandardLayout(String repoUrl) throws Exception {
        SVNRepository repository = SVNRepositoryFactory.create(SVNURL.parseURIEncoded(repoUrl));
        org.tmatesoft.svn.core.io.ISVNEditor editor = repository.getCommitEditor("init layout", null);
        editor.openRoot(-1);

        editor.addDir("trunk", null, -1);
        addFile(editor, "trunk/a.txt", "trunk-a");
        editor.addDir("trunk/src", null, -1);
        addFile(editor, "trunk/src/Main.java", "class Main {}");
        editor.closeDir(); // trunk/src
        editor.closeDir(); // trunk

        editor.addDir("branches", null, -1);
        editor.addDir("branches/1.0", null, -1);
        addFile(editor, "branches/1.0/b.txt", "branch-b");
        editor.closeDir(); // branches/1.0
        editor.closeDir(); // branches

        editor.addDir("tags", null, -1);
        editor.addDir("tags/v1", null, -1);
        addFile(editor, "tags/v1/c.txt", "tag-c");
        editor.closeDir(); // tags/v1
        editor.closeDir(); // tags

        editor.closeDir(); // root
        SVNCommitInfo info = editor.closeEdit();
        assertTrue(info.getNewRevision() >= 0, "commit failed: " + info.getErrorMessage());
    }

    private static void addFile(org.tmatesoft.svn.core.io.ISVNEditor editor, String path, String content)
            throws Exception {
        editor.addFile(path, null, -1);
        editor.applyTextDelta(path, null);
        SVNDeltaGenerator deltaGenerator = new SVNDeltaGenerator();
        byte[] bytes = content.getBytes(StandardCharsets.UTF_8);
        deltaGenerator.sendDelta(path, new ByteArrayInputStream(bytes), editor, true);
        editor.closeFile(path, null);
    }

    private static String readEntry(ZipFile zip, String name) throws Exception {
        ZipEntry entry = zip.getEntry(name);
        assertTrue(entry != null, "missing entry: " + name);
        java.io.ByteArrayOutputStream buffer = new java.io.ByteArrayOutputStream();
        try (java.io.InputStream in = zip.getInputStream(entry)) {
            byte[] chunk = new byte[4096];
            int read;
            while ((read = in.read(chunk)) >= 0) {
                buffer.write(chunk, 0, read);
            }
        }
        return new String(buffer.toByteArray(), StandardCharsets.UTF_8);
    }
}
