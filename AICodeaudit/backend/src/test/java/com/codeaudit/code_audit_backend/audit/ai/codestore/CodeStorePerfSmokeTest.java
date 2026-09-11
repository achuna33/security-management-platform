package com.codeaudit.code_audit_backend.audit.ai.codestore;

import com.codeaudit.code_audit_backend.audit.ai.CallChainCodeExtractor;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.entity.CodeStoreImportState;
import com.codeaudit.code_audit_backend.entity.CodeStoreMethodBlock;
import com.codeaudit.code_audit_backend.repository.CodeStoreImportStateRepository;
import com.codeaudit.code_audit_backend.repository.CodeStoreMethodBlockRepository;
import com.codeaudit.code_audit_backend.repository.CodeStoreSourceFileRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.test.util.ReflectionTestUtils;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * 性能冒烟门禁(§15):1 万方法块 + FileBlobStore 真文件,随机点名 200 次,
 * 断言平均 < 10ms 且 p99 < 50ms(门禁口径的压缩版;真实 10 万块规模随 §8.5 集成验收另测)。
 */
class CodeStorePerfSmokeTest {

    @TempDir
    Path tempDir;

    private CodeStoreMethodBlockRepository blockRepo;
    private CodeStoreImportStateRepository stateRepo;
    private FileBlobStore blobStore;
    private SupplementSourceRouter router;
    private ProjectArchiveSession session;

    private final Map<String, List<CodeStoreMethodBlock>> hashIndex = new ConcurrentHashMap<>();
    private final AtomicLong idSeq = new AtomicLong(1);

    @BeforeEach
    void setUp() throws Exception {
        blockRepo = mock(CodeStoreMethodBlockRepository.class);
        stateRepo = mock(CodeStoreImportStateRepository.class);
        blobStore = new FileBlobStore(tempDir.toString());
        ContentBlobStoreFactory factory = mock(ContentBlobStoreFactory.class);
        when(factory.active()).thenReturn(blobStore);

        // 会话仅需可打开的 ZIP(storeUsable 校验 isZipReady;查询路径不读归档内容)
        try (java.util.zip.ZipOutputStream zos = new java.util.zip.ZipOutputStream(
                java.nio.file.Files.newOutputStream(tempDir.resolve("perf.zip")))) {
            zos.putNextEntry(new java.util.zip.ZipEntry("placeholder.txt"));
            zos.write("x".getBytes("UTF-8"));
            zos.closeEntry();
        }

        // 内存哈希索引仓储(只桩查询侧用到的两个方法)
        when(blockRepo.findByProjectIdAndFileUuidAndSignatureHashIn(anyLong(), anyString(), any(Collection.class)))
                .thenAnswer(inv -> {
                    @SuppressWarnings("unchecked")
                    Collection<String> hashes = inv.getArgument(2);
                    List<CodeStoreMethodBlock> out = new ArrayList<>();
                    for (String h : hashes) {
                        List<CodeStoreMethodBlock> rows = hashIndex.get(h);
                        if (rows != null) {
                            out.addAll(rows);
                        }
                    }
                    return out;
                });
        CodeStoreImportState ready = new CodeStoreImportState();
        ready.setProjectId(1L);
        ready.setFileUuid("perf.zip");
        ready.setStatus(CodeStoreImportState.STATUS_READY);
        when(stateRepo.findById(1L)).thenReturn(Optional.of(ready));

        CallChainCodeExtractor extractor = new CallChainCodeExtractor();
        ReflectionTestUtils.setField(extractor, "uploadFilePath", tempDir.toString());
        router = new SupplementSourceRouter(blockRepo,
                mock(CodeStoreSourceFileRepository.class), stateRepo, factory, extractor, null, null);
        ReflectionTestUtils.setField(router, "enabled", true);
        ReflectionTestUtils.setField(router, "projectIdsRaw", "");

        session = ProjectArchiveSession.open(tempDir.toString(), "perf.zip", null);
    }

    @Test
    void tenThousandBlocks_randomLookups_underLatencyBudget() {
        final int blocks = 10_000;
        String[] canonicalSigs = new String[blocks];
        for (int i = 0; i < blocks; i++) {
            String body = "int perfMethod" + i + "(int x) { return x + " + i + "; }";
            String contentKey = blobStore.putText(1L, body);
            String signature = "com.perf.Cls" + (i / 50) + ".perfMethod" + i + "(I)I";
            canonicalSigs[i] = signature;
            CodeStoreMethodBlock row = new CodeStoreMethodBlock();
            row.setId(idSeq.getAndIncrement());
            row.setProjectId(1L);
            row.setFileUuid("perf.zip");
            row.setFileId((long) (i / 50));
            row.setEntryPath("src/com/perf/Cls" + (i / 50) + ".java");
            row.setLanguage("java");
            row.setSignature(signature);
            row.setSignatureKind(CodeStoreMethodBlock.KIND_CANONICAL);
            row.setSignatureHash(SignatureKeys.sha256Hex(signature));
            row.setOwnerName("com.perf.Cls" + (i / 50));
            row.setStartLine(i % 500 + 1);
            row.setEndLine(i % 500 + 5);
            row.setContentKey(contentKey);
            row.setContentBytes(body.length());
            hashIndex.computeIfAbsent(row.getSignatureHash(), k -> new ArrayList<>()).add(row);
        }

        java.util.Random random = new java.util.Random(42);
        long[] latencies = new long[200];
        int hits = 0;
        for (int i = 0; i < latencies.length; i++) {
            String sig = canonicalSigs[random.nextInt(blocks)];
            long start = System.nanoTime();
            String content = router.loadMethodBlock(1L, session, sig);
            latencies[i] = (System.nanoTime() - start) / 1_000_000;
            if (content != null && content.contains("perfMethod")) {
                hits++;
            }
        }
        assertTrue(hits >= 198, "命中率异常: " + hits + "/200");

        long total = 0;
        long[] sorted = latencies.clone();
        java.util.Arrays.sort(sorted);
        for (long l : sorted) {
            total += l;
        }
        double avg = total / (double) sorted.length;
        long p99 = sorted[(int) (sorted.length * 0.99) - 1];
        assertTrue(avg < 10, "平均延迟超预算: " + avg + "ms");
        assertTrue(p99 < 50, "p99 超预算: " + p99 + "ms");
    }
}
