package com.codeaudit.code_audit_backend.audit.ai.codestore;

import com.codeaudit.code_audit_backend.audit.ai.CallChainCodeExtractor;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.entity.CodeStoreImportState;
import com.codeaudit.code_audit_backend.entity.CodeStoreMethodBlock;
import com.codeaudit.code_audit_backend.entity.CodeStoreSourceFile;
import com.codeaudit.code_audit_backend.repository.CodeStoreImportStateRepository;
import com.codeaudit.code_audit_backend.repository.CodeStoreMethodBlockRepository;
import com.codeaudit.code_audit_backend.repository.CodeStoreSourceFileRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mockito;
import org.springframework.test.util.ReflectionTestUtils;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * 对拍门禁(docs/supplement-code-store-design.md §15,阶段二唯一验收):
 * 同一归档,导入内容库后,对全部 canonical/variant 签名与代表性 hint 形态,
 * 断言 Router(索引+blob)与 CallChainCodeExtractor(运行时解档)逐签名结果等价。
 *
 * <p>覆盖样本:普通方法、内部类、接口声明、重载候选、Go 方法/包级函数、
 * 跨文件同签名(语料级歧义→归档兜底)、未命中签名(双 null)。
 */
class CodeStoreParityGateTest {

    @TempDir
    Path tempDir;

    private CodeStoreSourceFileRepository sourceRepo;
    private CodeStoreMethodBlockRepository blockRepo;
    private CodeStoreImportStateRepository stateRepo;
    private FileBlobStore blobStore;
    private ContentBlobStoreFactory factory;
    private ArtifactContentImporter importer;
    private CallChainCodeExtractor extractor;
    private SupplementSourceRouter router;

    private final Map<String, CodeStoreSourceFile> sourceTable = new LinkedHashMap<>();
    private final Map<String, CodeStoreMethodBlock> blockTable = new LinkedHashMap<>();
    private final Map<Long, CodeStoreImportState> stateTable = new LinkedHashMap<>();
    private final AtomicLong idSeq = new AtomicLong(1);

    @BeforeEach
    void setUp() {
        sourceRepo = mock(CodeStoreSourceFileRepository.class);
        blockRepo = mock(CodeStoreMethodBlockRepository.class);
        stateRepo = mock(CodeStoreImportStateRepository.class);
        stubSourceRepo();
        stubBlockRepo();
        when(stateRepo.findById(anyLong()))
                .thenAnswer(inv -> Optional.ofNullable(stateTable.get(inv.getArgument(0))));
        Mockito.doAnswer(inv -> {
            stateTable.put(inv.getArgument(0), inv.getArgument(0, CodeStoreImportState.class));
            return null;
        }).when(stateRepo).deleteById(anyLong());
        when(stateRepo.save(any(CodeStoreImportState.class))).thenAnswer(inv -> {
            CodeStoreImportState s = inv.getArgument(0);
            stateTable.put(s.getProjectId(), s);
            return s;
        });

        blobStore = new FileBlobStore(tempDir.toString());
        factory = mock(ContentBlobStoreFactory.class);
        when(factory.active()).thenReturn(blobStore);

        importer = new ArtifactContentImporter(sourceRepo, blockRepo, stateRepo, factory);
        ReflectionTestUtils.setField(importer, "uploadFilePath", tempDir.toString());
        ReflectionTestUtils.setField(importer, "fileSizeCap", 1024 * 1024L);
        ReflectionTestUtils.setField(importer, "maxBlocksPerFile", 5000);
        ReflectionTestUtils.setField(importer, "maxBlocksPerProject", 2_000_000L);
        ReflectionTestUtils.setField(importer, "maxEntries", 200000);
        ReflectionTestUtils.setField(importer, "maxVersions", 2);

        extractor = new CallChainCodeExtractor();
        ReflectionTestUtils.setField(extractor, "uploadFilePath", tempDir.toString());

        router = new SupplementSourceRouter(blockRepo, sourceRepo, stateRepo, factory, extractor, null, null);
        ReflectionTestUtils.setField(router, "enabled", true);
        ReflectionTestUtils.setField(router, "projectIdsRaw", "");
    }

    private void stubSourceRepo() {
        when(sourceRepo.save(any(CodeStoreSourceFile.class))).thenAnswer(inv -> {
            CodeStoreSourceFile row = inv.getArgument(0);
            if (row.getId() == null) {
                row.setId(idSeq.getAndIncrement());
            }
            sourceTable.put(row.getProjectId() + "|" + row.getFileUuid() + "|" + row.getPath(), row);
            return row;
        });
        when(sourceRepo.findByProjectIdAndFileUuidAndPath(anyLong(), anyString(), anyString()))
                .thenAnswer(inv -> Optional.ofNullable(
                        sourceTable.get(inv.getArgument(0) + "|" + inv.getArgument(1) + "|" + inv.getArgument(2))));
        Mockito.doAnswer(inv -> {
            Long pid = inv.getArgument(0);
            @SuppressWarnings("unchecked")
            Collection<String> keep = inv.getArgument(1);
            sourceTable.keySet().removeIf(k -> k.startsWith(pid + "|") && !keep.contains(k.split("\\|")[1]));
            return null;
        }).when(sourceRepo).deleteByProjectIdAndFileUuidNotIn(anyLong(), any(Collection.class));
        Mockito.doAnswer(inv -> {
            Long pid = inv.getArgument(0);
            sourceTable.keySet().removeIf(k -> k.startsWith(pid + "|"));
            return null;
        }).when(sourceRepo).deleteByProjectId(anyLong());
        when(sourceRepo.findRecentFileUuids(anyLong())).thenReturn(new ArrayList<>());
    }

    private void stubBlockRepo() {
        when(blockRepo.saveAll(any())).thenAnswer(inv -> {
            @SuppressWarnings("unchecked")
            Iterable<CodeStoreMethodBlock> rows = inv.getArgument(0);
            List<CodeStoreMethodBlock> saved = new ArrayList<>();
            for (CodeStoreMethodBlock row : rows) {
                if (row.getId() == null) {
                    row.setId(idSeq.getAndIncrement());
                }
                // 键尾带行 id：同一条目里多个声明可以共享同一个 (kind, hash)——C# 重载的裸名变体、
                // PHP / Python 一个文件里两个类的同名方法——内存表不能让后一行覆盖前一行
                //（生产表 method_block 上没有这样的唯一约束，多行并存，查询侧据此判歧义）
                blockTable.put(row.getProjectId() + "|" + row.getFileUuid() + "|" + row.getEntryPath()
                        + "|" + row.getSignatureKind() + "|" + row.getSignatureHash() + "|" + row.getId(), row);
                saved.add(row);
            }
            return saved;
        });
        when(blockRepo.findByProjectIdAndFileUuidAndEntryPath(anyLong(), anyString(), anyString()))
                .thenAnswer(inv -> {
                    String prefix = inv.getArgument(0) + "|" + inv.getArgument(1) + "|" + inv.getArgument(2) + "|";
                    List<CodeStoreMethodBlock> out = new ArrayList<>();
                    for (Map.Entry<String, CodeStoreMethodBlock> e : blockTable.entrySet()) {
                        if (e.getKey().startsWith(prefix)) {
                            out.add(e.getValue());
                        }
                    }
                    return out;
                });
        when(blockRepo.findByProjectIdAndFileUuidAndSignatureHashIn(anyLong(), anyString(), any(Collection.class)))
                .thenAnswer(inv -> {
                    Long pid = inv.getArgument(0);
                    String uuid = inv.getArgument(1);
                    @SuppressWarnings("unchecked")
                    Collection<String> hashes = inv.getArgument(2);
                    List<CodeStoreMethodBlock> out = new ArrayList<>();
                    for (CodeStoreMethodBlock row : blockTable.values()) {
                        if (pid.equals(row.getProjectId()) && uuid.equals(row.getFileUuid())
                                && hashes.contains(row.getSignatureHash())) {
                            out.add(row);
                        }
                    }
                    return out;
                });
        Mockito.doAnswer(inv -> {
            String prefix = inv.getArgument(0) + "|" + inv.getArgument(1) + "|" + inv.getArgument(2) + "|";
            blockTable.keySet().removeIf(k -> k.startsWith(prefix));
            return null;
        }).when(blockRepo).deleteByProjectIdAndFileUuidAndEntryPath(anyLong(), anyString(), anyString());
        Mockito.doAnswer(inv -> {
            Long pid = inv.getArgument(0);
            @SuppressWarnings("unchecked")
            Collection<String> keep = inv.getArgument(1);
            blockTable.keySet().removeIf(k -> k.startsWith(pid + "|") && !keep.contains(k.split("\\|")[1]));
            return null;
        }).when(blockRepo).deleteByProjectIdAndFileUuidNotIn(anyLong(), any(Collection.class));
        Mockito.doAnswer(inv -> {
            Long pid = inv.getArgument(0);
            blockTable.keySet().removeIf(k -> k.startsWith(pid + "|"));
            return null;
        }).when(blockRepo).deleteByProjectId(anyLong());
    }

    private void writeFixture() throws Exception {
        Path artifact = tempDir.resolve("parity.zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(artifact))) {
            put(zos, "src/com/x/util/OrderUtil.java", (
                    "package com.x.util;\n"
                    + "public final class OrderUtil {\n"
                    + "  public String pick(String orderBy, boolean isDesc) {\n"
                    + "    return orderBy + (isDesc ? \" desc\" : \" asc\");\n  }\n"
                    + "  public String pick(String orderBy) {\n    return orderBy;\n  }\n"
                    + "}\n").getBytes(StandardCharsets.UTF_8));
            put(zos, "src/com/x/util/Outer.java", (
                    "package com.x.util;\n"
                    + "public class Outer {\n"
                    + "  public String run(String s) {\n    return helper(s);\n  }\n"
                    + "  class Inner {\n    public int size() {\n      return 1;\n    }\n  }\n"
                    + "  private String helper(String s) {\n    return s;\n  }\n"
                    + "}\n").getBytes(StandardCharsets.UTF_8));
            put(zos, "src/com/x/svc/Gateway.java", (
                    "package com.x.svc;\n"
                    + "public interface Gateway {\n"
                    + "  String route(String target);\n"
                    + "}\n").getBytes(StandardCharsets.UTF_8));
            put(zos, "go.mod", "module github.com/x/demo\n\ngo 1.21\n".getBytes(StandardCharsets.UTF_8));
            put(zos, "a/service/user.go", (
                    "package service\n\n"
                    + "func (u *UserService) Query(name string) (string, error) {\n"
                    + "\treturn name, nil\n}\n\n"
                    + "func DoWork() error {\n\treturn nil\n}\n").getBytes(StandardCharsets.UTF_8));
            // 语料级歧义样本:不同目录同包尾名,Recv.M/裸名变体将命中两个文件
            put(zos, "b/service/user.go", (
                    "package service\n\n"
                    + "func (u *UserService) Query(id int) (string, error) {\n"
                    + "\treturn \"b\", nil\n}\n").getBytes(StandardCharsets.UTF_8));
            put(zos, "config/app.xml",
                    "<mapper><select id=\"pick\">SELECT 1</select></mapper>\n".getBytes(StandardCharsets.UTF_8));
            // PHP / Python 样本:一个文件里两个类的同名方法 + 顶层函数(脚本语言键族对拍)
            put(zos, "app/Services/Orders.php", (
                    "<?php\n"                                  // 1
                    + "namespace App\\Services;\n"             // 2
                    + "\n"                                     // 3
                    + "class OrderService {\n"                // 4
                    + "    /** 订单合计 */\n"                   // 5
                    + "    public function total($id)\n"      // 6
                    + "    {\n"                                // 7
                    + "        return (int) $id;\n"           // 8
                    + "    }\n"                                // 9
                    + "}\n"                                    // 10
                    + "class CartService {\n"                 // 11
                    + "    public function total($items)\n"   // 12
                    + "    {\n"                                // 13
                    + "        return count($items);\n"      // 14
                    + "    }\n"                                // 15
                    + "}\n"                                    // 16
                    + "function get_user_by_id($id) { return $id; }\n").getBytes(StandardCharsets.UTF_8)); // 17
            put(zos, "users/views.py", (
                    "import os\n"                              // 1
                    + "\n"                                     // 2
                    + "\n"                                     // 3
                    + "class UserService:\n"                   // 4
                    + "    def query(self, uid):\n"            // 5
                    + "        return uid\n"                   // 6
                    + "\n"                                     // 7
                    + "class OrderService:\n"                 // 8
                    + "    def query(self, oid):\n"            // 9
                    + "        return oid\n"                   // 10
                    + "\n"                                     // 11
                    + "def load_user(uid):\n"                 // 12
                    + "    return uid\n").getBytes(StandardCharsets.UTF_8)); // 13
        }
    }

    private static void put(ZipOutputStream zos, String name, byte[] bytes) throws Exception {
        zos.putNextEntry(new ZipEntry(name));
        zos.write(bytes);
        zos.closeEntry();
    }

    /** 脚本语言键族(PHP / Python)对拍:内容库命中与归档兜底逐签名等价,且 store 侧确实在命中(不是全落归档)。 */
    @Test
    void scriptLanguageSignatures_resolveIdentically_storeVsArchive() throws Exception {
        writeFixture();
        assertEquals(CodeStoreImportState.STATUS_READY, importer.importProject(1L, "parity.zip").getStatus());
        try (ProjectArchiveSession session = ProjectArchiveSession.open(tempDir.toString(), "parity.zip", null)) {
            // 唯一声明:store 命中(计数 +1),正文与归档同源
            long hitsBefore = router.counters().hits;
            String function = "php:app/Services/Orders.php#get_user_by_id";
            String expectedFunction = extractor.loadFullMethodBlock(session, function);
            assertTrue(expectedFunction.contains("function get_user_by_id($id)"));
            assertEquals(expectedFunction, router.loadMethodBlock(1L, session, function));
            assertEquals(hitsBefore + 1, router.counters().hits, "PHP 函数应由内容库命中");

            // worker 的类限定量态:两个类的同名方法,store 精确命中点名的那个类
            hitsBefore = router.counters().hits;
            String qualified = "php:app/Services/Orders.php#CartService::total";
            String expectedQualified = extractor.loadFullMethodBlock(session, qualified);
            assertTrue(expectedQualified.contains("count($items)"));
            assertEquals(expectedQualified, router.loadMethodBlock(1L, session, qualified));
            assertEquals(hitsBefore + 1, router.counters().hits);

            // 行号段 / @L 行号:两侧同一口径(归档此前不认 PHP 的 @L,整串当方法名只能退整文件)
            assertEquals(extractor.loadFullMethodBlock(session, "php:app/Services/Orders.php#total#12"),
                    router.loadMethodBlock(1L, session, "php:app/Services/Orders.php#total#12"));
            assertEquals(extractor.loadFullMethodBlock(session, "php:app/Services/Orders.php#total@L13"),
                    router.loadMethodBlock(1L, session, "php:app/Services/Orders.php#total@L13"));

            // 无类限定、无行号的同名方法:store 判歧义 → 归档兜底,不在 store 侧随便挑一个类的方法
            hitsBefore = router.counters().hits;
            String ambiguous = "php:app/Services/Orders.php#total";
            assertEquals(extractor.loadFullMethodBlock(session, ambiguous),
                    router.loadMethodBlock(1L, session, ambiguous));
            assertEquals(hitsBefore, router.counters().hits, "歧义不得记为命中");

            // Python:限定名精确命中(两个类各有 query);末段名歧义 → 归档;模块级函数命中
            hitsBefore = router.counters().hits;
            String pyQualified = "python:users/views.py#OrderService.query";
            String expectedPy = extractor.loadFullMethodBlock(session, pyQualified);
            assertTrue(expectedPy.contains("return oid"));
            assertEquals(expectedPy, router.loadMethodBlock(1L, session, pyQualified));
            assertEquals(hitsBefore + 1, router.counters().hits);
            assertEquals(extractor.loadFullMethodBlock(session, "python:users/views.py#query"),
                    router.loadMethodBlock(1L, session, "python:users/views.py#query"));
            assertEquals(extractor.loadFullMethodBlock(session, "python:users/views.py#load_user"),
                    router.loadMethodBlock(1L, session, "python:users/views.py#load_user"));

            // 无前缀路径形态、未命中签名:双路一致
            assertEquals(expectedFunction,
                    router.loadMethodBlock(1L, session, "app/Services/Orders.php#get_user_by_id"));
            assertEquals(extractor.loadFullMethodBlock(session, "php:app/Services/Orders.php#missing"),
                    router.loadMethodBlock(1L, session, "php:app/Services/Orders.php#missing"));
            assertEquals(extractor.loadFullMethodBlock(session, "python:users/views.py#nope"),
                    router.loadMethodBlock(1L, session, "python:users/views.py#nope"));
        }
    }

    @Test
    void everyImportedSignature_resolvesIdentically_storeVsArchive() throws Exception {
        writeFixture();
        ArtifactContentImporter.ImportResult result = importer.importProject(1L, "parity.zip");
        assertEquals(CodeStoreImportState.STATUS_READY, result.getStatus());
        assertTrue(result.getBlockCount() > 0, "fixture 应产出方法块");

        try (ProjectArchiveSession session = ProjectArchiveSession.open(tempDir.toString(), "parity.zip", null)) {
            int checked = 0;
            // 对拍域 = canonical 行签名(生产链路实际送入 loadMethodBlock 的 frame logicalSignature
            // 与 fallback candidate 均为完整形态;裸名/短名 variant 行是 store 侧额外命中能力,
            // 归档路径从不接收裸名——见设计文档 §6.2.1 能力矩阵)
            for (CodeStoreMethodBlock row : blockTable.values()) {
                if (!CodeStoreMethodBlock.KIND_CANONICAL.equals(row.getSignatureKind())) {
                    continue;
                }
                String sig = row.getSignature();
                String expected = extractor.loadFullMethodBlock(session, sig);
                String actual = router.loadMethodBlock(1L, session, sig);
                assertEquals(expected, actual, "对拍不等价 signature=" + sig);
                checked++;
            }
            assertTrue(checked >= 7, "canonical 签名样本数不足: " + checked);

            // Go 包尾段变体(go:tail#Recv.M):store 命中两文件 → 语料歧义 → 归档兜底,与现状同序
            String tailForm = "go:service#UserService.Query";
            assertEquals(extractor.loadFullMethodBlock(session, tailForm),
                    router.loadMethodBlock(1L, session, tailForm));

            // 语料级歧义短形式(双路径一致,均按归档次序)
            String ambiguousGo = "UserService.Query";
            assertEquals(extractor.loadFullMethodBlock(session, ambiguousGo),
                    router.loadMethodBlock(1L, session, ambiguousGo));

            // Go 完整逻辑串(带 func 签名段)
            String goFull = "go:github.com/x/demo/a/service#UserService.Query func(string) (string, error)";
            assertEquals(extractor.loadFullMethodBlock(session, goFull),
                    router.loadMethodBlock(1L, session, goFull));

            // 未命中签名:双 null
            assertEquals(extractor.loadFullMethodBlock(session, "com.nothing.Missing.void()"),
                    router.loadMethodBlock(1L, session, "com.nothing.Missing.void()"));

            // 命中计数为正(观测生效)
            SupplementSourceRouter.CodeStoreCounters counters = router.counters();
            assertTrue(counters.hits + counters.misses + counters.ambiguous > 0);
        }
    }

    /** 阶段四消歧增强(§6.2.1 @L / §6.6 owner LookupHints):
     *  跨文件同签名(语料级歧义)经 owner 提示在 store 内消歧;@L 行号过滤不得误伤单文件命中。 */
    @Test
    void corpusAmbiguity_disambiguatedByOwnerAndLineHint() throws Exception {
        writeFixture();
        assertEquals(CodeStoreImportState.STATUS_READY,
                importer.importProject(1L, "parity.zip").getStatus());
        try (ProjectArchiveSession session = ProjectArchiveSession.open(tempDir.toString(), "parity.zip", null)) {
            // 基线:无提示的短形式 → 归档兜底(与 extractor 等价)
            String shortForm = "UserService.Query";
            assertEquals(extractor.loadFullMethodBlock(session, shortForm),
                    router.loadMethodBlock(1L, session, shortForm));

            // owner 提示消歧:a 包 owner 取回 a/service 的 Query(参数 name);b 包取回 b 的(参数 id)
            String byOwnerA = router.loadMethodBlock(1L, session, shortForm, "github.com/x/demo/a/service");
            org.junit.jupiter.api.Assertions.assertNotNull(byOwnerA);
            assertTrue(byOwnerA.contains("name"), "owner=a 应命中 a/service 的 Query(name 参数)");
            String byOwnerB = router.loadMethodBlock(1L, session, shortForm, "github.com/x/demo/b/service");
            org.junit.jupiter.api.Assertions.assertNotNull(byOwnerB);
            assertTrue(byOwnerB.contains("id"), "owner=b 应命中 b/service 的 Query(id 参数)");

            // @L 行号路径不误伤单文件命中:DoWork 仅在 a/service(@L 后缀被剥离,canonical 正常命中)
            String doWorkFull = "go:github.com/x/demo/a/service#DoWork";
            assertEquals(extractor.loadFullMethodBlock(session, doWorkFull),
                    router.loadMethodBlock(1L, session, doWorkFull + "@L7"));
        }
    }

    @Test
    void disabledSwitch_routesStraightToArchive() throws Exception {
        writeFixture();
        importer.importProject(1L, "parity.zip");
        ReflectionTestUtils.setField(router, "enabled", false);
        try (ProjectArchiveSession session = ProjectArchiveSession.open(tempDir.toString(), "parity.zip", null)) {
            String sig = "go:github.com/x/demo/a/service#UserService.Query";
            assertEquals(extractor.loadFullMethodBlock(session, sig),
                    router.loadMethodBlock(1L, session, sig));
        }
    }

    /** 文件级取码对拍(§6.2.1):store 精确路径命中与 session.readEntryText 同源等价;
     *  非精确路径(包目录)与缺失路径返回 null,由调用方走归档聚合/兜底。 */
    @Test
    void fileLevelText_storeExactPathMatchesArchiveRead() throws Exception {
        writeFixture();
        assertEquals(CodeStoreImportState.STATUS_READY,
                importer.importProject(1L, "parity.zip").getStatus());
        try (ProjectArchiveSession session = ProjectArchiveSession.open(tempDir.toString(), "parity.zip", null)) {
            String[] exactPaths = {
                    "config/app.xml", "a/service/user.go", "b/service/user.go",
                    "src/com/x/util/OrderUtil.java"
            };
            for (String path : exactPaths) {
                String expected = session.readEntryText(path, 1024 * 1024L);
                org.junit.jupiter.api.Assertions.assertNotNull(expected, path);
                assertEquals(expected, router.loadFileText(1L, session, path), "文件级对拍不等价: " + path);
            }
            // 路径归一形态(前导斜杠)等价命中
            assertEquals(session.readEntryText("a/service/user.go", 1024 * 1024L),
                    router.loadFileText(1L, session, "/a/service/user.go"));
            // 非精确路径(包目录)与缺失路径 → null(调用方走归档聚合/兜底)
            org.junit.jupiter.api.Assertions.assertNull(router.loadFileText(1L, session, "a/service"));
            org.junit.jupiter.api.Assertions.assertNull(router.loadFileText(1L, session, "missing/none.xml"));
            // 关闭开关后文件级也回退 null
            ReflectionTestUtils.setField(router, "enabled", false);
            org.junit.jupiter.api.Assertions.assertNull(router.loadFileText(1L, session, "config/app.xml"));
        }
    }
}
