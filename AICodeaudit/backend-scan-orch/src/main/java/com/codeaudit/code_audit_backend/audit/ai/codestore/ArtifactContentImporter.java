package com.codeaudit.code_audit_backend.audit.ai.codestore;

import com.codeaudit.code_audit_backend.audit.ai.CallChainSignatureUtils;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.audit.ai.ScriptDefinitionIndex;
import com.codeaudit.code_audit_backend.audit.ai.ScriptMethodExtractor;
import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveEntryUtils;
import com.codeaudit.code_audit_backend.entity.CodeStoreImportState;
import com.codeaudit.code_audit_backend.entity.CodeStoreMethodBlock;
import com.codeaudit.code_audit_backend.entity.CodeStoreSourceFile;
import com.codeaudit.code_audit_backend.repository.CodeStoreImportStateRepository;
import com.codeaudit.code_audit_backend.repository.CodeStoreMethodBlockRepository;
import com.codeaudit.code_audit_backend.repository.CodeStoreSourceFileRepository;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Date;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 补码内容库导入器(docs/supplement-code-store-design.md §5,v2.1)。
 *
 * <p>三层纪律:索引窄行进 MySQL;正文经 {@link ContentBlobStore} 内容寻址落制品层
 * (canonical/variant 共享 content_key,不复制正文);全部解析复用
 * {@link ProjectArchiveSession} 既有实现——禁止第二套解析器。
 *
 * <p>三级幂等:整包 sha256 短路 → 文件 sha256 短路(跳过方法块重写)→ blob 键短路。
 * 护栏(条数帽,替代 v1 字节配额):max-entries / max-blocks-per-file / max-blocks-per-project;
 * 项目行数超限 → 整体 FAILED(查询回退归档,行为=现状,§7)。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class ArtifactContentImporter {

    private final CodeStoreSourceFileRepository sourceFileRepository;
    private final CodeStoreMethodBlockRepository methodBlockRepository;
    private final CodeStoreImportStateRepository importStateRepository;
    private final ContentBlobStoreFactory blobStoreFactory;

    @Value("${uploadFilePath:${user.dir}/uploads/}")
    private String uploadFilePath;

    /** 单文件正文入库上限(字节),超限 content_key 置空、查询走归档兜底。 */
    @Value("${ai.audit.code-store-file-size-cap:1048576}")
    private long fileSizeCap;

    /** 单文件方法块行数上限,防生成代码巨文件。 */
    @Value("${ai.audit.code-store-max-blocks-per-file:5000}")
    private int maxBlocksPerFile;

    /** 项目方法块总行数护栏(索引层保护)。 */
    @Value("${ai.audit.code-store-max-blocks-per-project:2000000}")
    private long maxBlocksPerProject;

    /** 导入条目总数护栏。 */
    @Value("${ai.audit.code-store-max-entries:200000}")
    private int maxEntries;

    /** 索引层保留的归档版本窗口(当前 + 历史)。 */
    @Value("${ai.audit.code-store-max-versions:2}")
    private int maxVersions;

    private final ConcurrentHashMap<Long, Object> projectLocks = new ConcurrentHashMap<>();

    /** 导入结果(手动 API / 观测用)。 */
    @Getter
    public static class ImportResult {
        private String status;
        private String blobBackend;
        private boolean skipped;
        private int entryCount;
        private int blockCount;
        private long bytesTotal;
        private String message;

        static ImportResult skipped(String reason) {
            ImportResult r = new ImportResult();
            r.skipped = true;
            r.message = reason;
            return r;
        }

        static ImportResult failed(String message) {
            ImportResult r = new ImportResult();
            r.status = CodeStoreImportState.STATUS_FAILED;
            r.message = message;
            return r;
        }

        static ImportResult ok(String status, String backend, int entries, int blocks, long bytes) {
            ImportResult r = new ImportResult();
            r.status = status;
            r.blobBackend = backend;
            r.entryCount = entries;
            r.blockCount = blocks;
            r.bytesTotal = bytes;
            return r;
        }
    }

    /** 对指定项目归档执行(或短路跳过)一次内容库导入。fileUuid = ProjectConfig.fileUuid。 */
    public ImportResult importProject(long projectId, String fileUuid) {
        if (fileUuid == null || fileUuid.trim().isEmpty()) {
            return failAndPersist(projectId, null, "fileUuid 为空");
        }
        Object lock = projectLocks.computeIfAbsent(projectId, k -> new Object());
        synchronized (lock) {
            try {
                return doImport(projectId, fileUuid.trim());
            } catch (Exception e) {
                log.error("内容库导入失败 projectId={}: {}", projectId, e.getMessage(), e);
                return failAndPersist(projectId, fileUuid, e.getMessage());
            } finally {
                projectLocks.remove(projectId, lock);
            }
        }
    }

    private ImportResult doImport(long projectId, String fileUuid) {
        Path artifact = resolveArtifactPath(fileUuid);
        if (artifact == null) {
            return failAndPersist(projectId, fileUuid, "归档文件不存在: " + fileUuid);
        }
        String artifactSha = sha256OfFile(artifact);
        Optional<CodeStoreImportState> existing = importStateRepository.findById(projectId);
        if (existing.isPresent()) {
            CodeStoreImportState state = existing.get();
            if (fileUuid.equals(state.getFileUuid())
                    && artifactSha != null && artifactSha.equals(state.getArtifactSha256())
                    && CodeStoreImportState.STATUS_READY.equals(state.getStatus())) {
                return ImportResult.skipped("同一归档已导入(READY)");
            }
        }
        ContentBlobStore blobs = blobStoreFactory.active();
        markRunning(projectId, fileUuid, artifactSha, blobs.backend(), existing.orElse(null));

        long blockCount = 0;
        long bytesTotal = 0;
        int entryCount = 0;
        try (ProjectArchiveSession session = ProjectArchiveSession.open(uploadFilePath, fileUuid, null)) {
            if (!session.isZipReady()) {
                return failAndPersist(projectId, fileUuid, "归档无法作为 ZIP 打开");
            }
            String goModule = session.readGoModuleName();

            List<ProjectArchiveSession.EntrySummary> summaries = session.listEntrySummaries();
            for (ProjectArchiveSession.EntrySummary summary : summaries) {
                if (entryCount >= maxEntries) {
                    log.warn("内容库导入达到条目护栏 projectId={} maxEntries={}", projectId, maxEntries);
                    break;
                }
                if (summary.isDirectory()) {
                    continue;
                }
                String name = summary.getName();
                String lower = name.toLowerCase(Locale.ROOT);
                if (lower.endsWith(".jar") || lower.endsWith(".war")) {
                    for (String nested : session.listNestedArchiveEntries(name)) {
                        if (nested.toLowerCase(Locale.ROOT).endsWith(".class")) {
                            entryCount++;
                            long[] stat = importJavaEntry(blobs, session, projectId, fileUuid, nested);
                            blockCount += stat[0];
                            bytesTotal += stat[1];
                        }
                    }
                    continue;
                }
                entryCount++;
                String language = SignatureKeys.languageOfEntry(name);
                long[] stat;
                if ("java".equals(language)) {
                    stat = importJavaEntry(blobs, session, projectId, fileUuid, name);
                } else if ("go".equals(language)) {
                    stat = importGoEntry(blobs, session, projectId, fileUuid, name, goModule);
                } else if ("csharp".equals(language)) {
                    // 2026-11-14 sitecms 车次：C# 方法块入库（此前走 other 文件级，
                    // sitecms block_count=0，supplement_methods 全线 0 命中）
                    stat = importCsharpEntry(blobs, session, projectId, fileUuid, name);
                } else if ("php".equals(language) || "python".equals(language)) {
                    // PHP / Python 方法块入库：此前同样只走 other 文件级，脚本语言的帧签名在内容库里
                    // 永远查不到方法块（全落归档兜底，命中率为 0、每次补码都要解档读文件）
                    stat = importScriptEntry(blobs, session, projectId, fileUuid, name, language);
                } else {
                    importOtherEntry(blobs, session, projectId, fileUuid, name, language);
                    stat = new long[] {0, 0};
                }
                blockCount += stat[0];
                bytesTotal += stat[1];
                if (blockCount > maxBlocksPerProject) {
                    return failAndPersist(projectId, fileUuid,
                            "方法块行数超过项目护栏 max-blocks-per-project=" + maxBlocksPerProject);
                }
            }
            String status = CodeStoreImportState.STATUS_READY;
            persistState(projectId, fileUuid, artifactSha, status, blobs.backend(),
                    entryCount, blockCount, bytesTotal, null);
            gcOldVersions(projectId, fileUuid);
            return ImportResult.ok(status, blobs.backend(), entryCount, (int) Math.min(blockCount, Integer.MAX_VALUE), bytesTotal);
        }
    }

    /** 返回 {新增方法块行数, blob 新写字节}。 */
    private long[] importJavaEntry(ContentBlobStore blobs, ProjectArchiveSession session,
                                   long projectId, String fileUuid, String entryName) {
        ProjectArchiveSession.JavaMethodEntry parsed = session.parseJavaEntry(entryName);
        if (parsed == null || parsed.getMethods().isEmpty()) {
            return new long[] {0, 0};
        }
        String content = session.readEntryText(entryName, fileSizeCap);
        CodeStoreSourceFile fileRow = upsertSourceFile(blobs, projectId, fileUuid, entryName, "java", content);
        if (fileRow == null || unchangedSkipBlocks(projectId, fileUuid, entryName,
                content != null ? SignatureKeys.sha256Hex(content) : null, fileRow)) {
            return new long[] {0, 0};
        }
        List<CodeStoreMethodBlock> rows = new ArrayList<>();
        long newBytes = 0;
        for (CodeParser.MethodInfo method : parsed.getMethods()) {
            if (rows.size() >= maxBlocksPerFile) {
                log.warn("单文件方法块超过护栏,截断 entry={} projectId={}", entryName, projectId);
                break;
            }
            String block = method.getMethodBlock();
            String contentKey;
            if (blobs.containsText(projectId, SignatureKeys.sha256Hex(block))) {
                contentKey = SignatureKeys.sha256Hex(block);
            } else {
                contentKey = blobs.putText(projectId, block);
                newBytes += block.getBytes(StandardCharsets.UTF_8).length;
            }
            List<String> keys = CallChainSignatureUtils.indexKeysForMethod(
                    parsed.getClassName(), method, parsed.getPackageName());
            int start = method.getStartLine();
            int end = method.getEndLine();
            for (int i = 0; i < keys.size(); i++) {
                rows.add(blockRow(projectId, fileUuid, fileRow.getId(), entryName, "java",
                        keys.get(i), i == 0 ? CodeStoreMethodBlock.KIND_CANONICAL : CodeStoreMethodBlock.KIND_VARIANT,
                        parsed.getClassName(), start, end, contentKey,
                        block.getBytes(StandardCharsets.UTF_8).length));
            }
        }
        replaceBlocks(projectId, fileUuid, entryName, rows);
        return new long[] {rows.size(), newBytes};
    }

    /** 返回 {新增方法块行数, blob 新写字节}。 */
    private long[] importGoEntry(ContentBlobStore blobs, ProjectArchiveSession session,
                                 long projectId, String fileUuid, String entryName, String goModule) {
        List<ProjectArchiveSession.GoMethodView> decls = session.listGoMethods(entryName);
        String content = session.readEntryText(entryName, fileSizeCap);
        CodeStoreSourceFile fileRow = upsertSourceFile(blobs, projectId, fileUuid, entryName, "go", content);
        if (decls.isEmpty() || fileRow == null || unchangedSkipBlocks(projectId, fileUuid, entryName,
                content != null ? SignatureKeys.sha256Hex(content) : null, fileRow)) {
            return new long[] {0, 0};
        }
        String pkg = goPackageForEntry(entryName, goModule);
        List<CodeStoreMethodBlock> rows = new ArrayList<>();
        long newBytes = 0;
        for (ProjectArchiveSession.GoMethodView decl : decls) {
            if (rows.size() >= maxBlocksPerFile) {
                log.warn("单文件方法块超过护栏,截断 entry={} projectId={}", entryName, projectId);
                break;
            }
            String block = decl.getBlock();
            String contentKey;
            if (blobs.containsText(projectId, SignatureKeys.sha256Hex(block))) {
                contentKey = SignatureKeys.sha256Hex(block);
            } else {
                contentKey = blobs.putText(projectId, block);
                newBytes += block.getBytes(StandardCharsets.UTF_8).length;
            }
            List<String> keys = SignatureKeys.goIndexKeys(pkg, decl.getReceiver(), decl.getMethodName());
            for (int i = 0; i < keys.size(); i++) {
                rows.add(blockRow(projectId, fileUuid, fileRow.getId(), entryName, "go",
                        keys.get(i), i == 0 ? CodeStoreMethodBlock.KIND_CANONICAL : CodeStoreMethodBlock.KIND_VARIANT,
                        pkg, decl.getDeclarationLine(), decl.getEndLine(), contentKey,
                        block.getBytes(StandardCharsets.UTF_8).length));
            }
        }
        replaceBlocks(projectId, fileUuid, entryName, rows);
        return new long[] {rows.size(), newBytes};
    }

    /**
     * C# 条目方法块入库（2026-11-14 sitecms 车次补码失败根因修复）。
     * 切片源 {@link CsharpMethodScanner}（行驱动状态机）；索引键
     * {@link SignatureKeys#csharpIndexKeys}——canonical 与 C# worker logicalId
     * （csharp:&lt;相对路径&gt;#&lt;Type&gt;.&lt;Method&gt;）权威形态对齐。
     * 返回 {新增方法块行数, blob 新写字节}。
     */
    private long[] importCsharpEntry(ContentBlobStore blobs, ProjectArchiveSession session,
                                     long projectId, String fileUuid, String entryName) {
        String content = session.readEntryText(entryName, fileSizeCap);
        List<CsharpMethodScanner.MethodView> decls = CsharpMethodScanner.scan(content);
        CodeStoreSourceFile fileRow = upsertSourceFile(blobs, projectId, fileUuid, entryName, "csharp", content);
        if (decls.isEmpty() || fileRow == null || unchangedSkipBlocks(projectId, fileUuid, entryName,
                content != null ? SignatureKeys.sha256Hex(content) : null, fileRow)) {
            return new long[] {0, 0};
        }
        String normalizedEntry = ArchiveEntryUtils.normalizeEntryPath(entryName);
        String[] lines = (content != null ? content : "")
                .replace("\r\n", "\n").replace('\r', '\n').split("\n", -1);
        List<CodeStoreMethodBlock> rows = new ArrayList<>();
        long newBytes = 0;
        for (CsharpMethodScanner.MethodView decl : decls) {
            if (rows.size() >= maxBlocksPerFile) {
                log.warn("单文件方法块超过护栏,截断 entry={} projectId={}", entryName, projectId);
                break;
            }
            if (decl.startLine < 1 || decl.endLine > lines.length || decl.startLine > decl.endLine) {
                continue;
            }
            StringBuilder block = new StringBuilder();
            for (int ln = decl.startLine; ln <= decl.endLine; ln++) {
                block.append(lines[ln - 1]).append('\n');
            }
            String blockText = block.toString();
            String contentKey;
            if (blobs.containsText(projectId, SignatureKeys.sha256Hex(blockText))) {
                contentKey = SignatureKeys.sha256Hex(blockText);
            } else {
                contentKey = blobs.putText(projectId, blockText);
                newBytes += blockText.getBytes(StandardCharsets.UTF_8).length;
            }
            List<String> keys = SignatureKeys.csharpIndexKeys(normalizedEntry, decl.className, decl.methodName);
            for (int i = 0; i < keys.size(); i++) {
                rows.add(blockRow(projectId, fileUuid, fileRow.getId(), entryName, "csharp",
                        keys.get(i), i == 0 ? CodeStoreMethodBlock.KIND_CANONICAL : CodeStoreMethodBlock.KIND_VARIANT,
                        decl.className, decl.startLine, decl.endLine, contentKey,
                        blockText.getBytes(StandardCharsets.UTF_8).length));
            }
        }
        replaceBlocks(projectId, fileUuid, entryName, rows);
        return new long[] {rows.size(), newBytes};
    }

    /**
     * PHP / Python 条目方法块入库。声明扫描与取码都复用归档侧同一套实现
     * （{@link ScriptDefinitionIndex#phpDeclarations} / {@link ScriptDefinitionIndex#pythonDeclarations}
     * 定位声明行，{@link ScriptMethodExtractor} 取整段块），保证「内容库命中」与「归档兜底」正文同源。
     * 索引键见 {@link SignatureKeys#phpIndexKeys} / {@link SignatureKeys#pythonIndexKeys}。
     * 返回 {新增方法块行数, blob 新写字节}。
     */
    private long[] importScriptEntry(ContentBlobStore blobs, ProjectArchiveSession session,
                                     long projectId, String fileUuid, String entryName, String language) {
        boolean php = "php".equals(language);
        String content = session.readEntryText(entryName, fileSizeCap);
        List<ScriptDefinitionIndex.Decl> decls = content == null
                ? new ArrayList<ScriptDefinitionIndex.Decl>()
                : php ? ScriptDefinitionIndex.phpDeclarations(content)
                      : ScriptDefinitionIndex.pythonDeclarations(content);
        CodeStoreSourceFile fileRow = upsertSourceFile(blobs, projectId, fileUuid, entryName, language, content);
        if (decls.isEmpty() || fileRow == null || unchangedSkipBlocks(projectId, fileUuid, entryName,
                content != null ? SignatureKeys.sha256Hex(content) : null, fileRow)) {
            return new long[] {0, 0};
        }
        String normalizedEntry = ArchiveEntryUtils.normalizeEntryPath(entryName);
        List<CodeStoreMethodBlock> rows = new ArrayList<>();
        long newBytes = 0;
        for (ScriptDefinitionIndex.Decl decl : decls) {
            if (rows.size() >= maxBlocksPerFile) {
                log.warn("单文件方法块超过护栏,截断 entry={} projectId={}", entryName, projectId);
                break;
            }
            Integer declarationLine = Integer.valueOf(decl.getLine());
            // 声明行做行号提示：同名声明（一个文件里多个类的同名方法）各取各的块
            ScriptMethodExtractor.Block block = php
                    ? ScriptMethodExtractor.extractPhp(content, decl.getName(), declarationLine)
                    : ScriptMethodExtractor.extractPython(content, decl.qualifiedName(), declarationLine);
            if (block == null || block.getText() == null || block.getText().trim().isEmpty()) {
                continue;
            }
            String blockText = block.getText();
            String contentKey;
            if (blobs.containsText(projectId, SignatureKeys.sha256Hex(blockText))) {
                contentKey = SignatureKeys.sha256Hex(blockText);
            } else {
                contentKey = blobs.putText(projectId, blockText);
                newBytes += blockText.getBytes(StandardCharsets.UTF_8).length;
            }
            List<String> keys = php
                    ? SignatureKeys.phpIndexKeys(normalizedEntry, decl.getOwner(), decl.getName(), decl.getLine())
                    : SignatureKeys.pythonIndexKeys(normalizedEntry, decl.qualifiedName());
            for (int i = 0; i < keys.size(); i++) {
                rows.add(blockRow(projectId, fileUuid, fileRow.getId(), entryName, language,
                        keys.get(i), i == 0 ? CodeStoreMethodBlock.KIND_CANONICAL : CodeStoreMethodBlock.KIND_VARIANT,
                        decl.getOwner(), block.getStartLine(), block.getEndLine(), contentKey,
                        blockText.getBytes(StandardCharsets.UTF_8).length));
            }
        }
        replaceBlocks(projectId, fileUuid, entryName, rows);
        return new long[] {rows.size(), newBytes};
    }

    private void importOtherEntry(ContentBlobStore blobs, ProjectArchiveSession session,
                                  long projectId, String fileUuid, String entryName, String language) {
        String content = isTextResourceEntry(entryName)
                ? session.readEntryText(entryName, fileSizeCap)
                : null;
        upsertSourceFile(blobs, projectId, fileUuid, entryName, language, content);
    }

    /** 文本资源扩展名白名单;不在名单的条目(.png/.class 字节流等)不占 blob 空间。 */
    static boolean isTextResourceEntry(String entryName) {
        String lower = entryName == null ? "" : entryName.toLowerCase(Locale.ROOT);
        for (String ext : TEXT_RESOURCE_EXTENSIONS) {
            if (lower.endsWith(ext)) {
                return true;
            }
        }
        return false;
    }

    private static final String[] TEXT_RESOURCE_EXTENSIONS = {
            ".xml", ".properties", ".yml", ".yaml", ".json", ".sql", ".txt", ".md",
            ".html", ".htm", ".css", ".js", ".mjs", ".ts", ".php", ".py", ".tmpl",
            ".gradle", ".cfg", ".ini", ".env", ".conf", ".vm", ".ftl", ".jsp"
    };

    /** source_file upsert + 正文 blob 化;返回持久化后的行(含 id)。 */
    private CodeStoreSourceFile upsertSourceFile(ContentBlobStore blobs, long projectId, String fileUuid,
                                                 String path, String language, String content) {
        String pathHash = SignatureKeys.sha256Hex(path);
        CodeStoreSourceFile row = sourceFileRepository
                .findByProjectIdAndFileUuidAndPath(projectId, fileUuid, path)
                .orElseGet(CodeStoreSourceFile::new);
        String contentKey = null;
        int bytes = 0;
        if (content != null) {
            bytes = content.getBytes(StandardCharsets.UTF_8).length;
            contentKey = SignatureKeys.sha256Hex(content);
            if (!blobs.containsText(projectId, contentKey)) {
                blobs.putText(projectId, content);
            }
        }
        row.setProjectId(projectId);
        row.setFileUuid(fileUuid);
        row.setPath(path);
        row.setPathHash(pathHash);
        row.setLanguage(language);
        // 内容未变时保留原 content_key(避免无谓覆盖);变化时更新
        if (content != null) {
            row.setSha256(contentKey);
            row.setContentKey(contentKey);
            row.setContentBytes(bytes);
        } else if (row.getSha256() == null) {
            row.setSha256("");
        }
        return sourceFileRepository.save(row);
    }

    /** 文件 sha 未变且已有方法块 → 跳过方法块重写(增量导入关键短路)。 */
    private boolean unchangedSkipBlocks(long projectId, String fileUuid, String entryName,
                                        String fileSha, CodeStoreSourceFile currentRow) {
        if (fileSha == null || fileSha.isEmpty()) {
            return false;
        }
        if (!fileSha.equals(currentRow.getSha256())) {
            return false;
        }
        return !methodBlockRepository
                .findByProjectIdAndFileUuidAndEntryPath(projectId, fileUuid, entryName)
                .isEmpty();
    }

    private CodeStoreMethodBlock blockRow(long projectId, String fileUuid, Long fileId, String entryName,
                                          String language, String signature, String kind, String owner,
                                          int startLine, int endLine, String contentKey, int contentBytes) {
        CodeStoreMethodBlock row = new CodeStoreMethodBlock();
        row.setProjectId(projectId);
        row.setFileUuid(fileUuid);
        row.setFileId(fileId);
        row.setEntryPath(entryName);
        row.setLanguage(language);
        row.setSignature(signature);
        row.setSignatureKind(kind);
        row.setSignatureHash(SignatureKeys.sha256Hex(signature));
        row.setOwnerName(owner);
        row.setStartLine(startLine);
        row.setEndLine(endLine);
        row.setContentKey(contentKey);
        row.setContentBytes(contentBytes);
        return row;
    }

    private void replaceBlocks(long projectId, String fileUuid, String entryName, List<CodeStoreMethodBlock> rows) {
        methodBlockRepository.deleteByProjectIdAndFileUuidAndEntryPath(projectId, fileUuid, entryName);
        if (!rows.isEmpty()) {
            methodBlockRepository.saveAll(rows);
        }
    }

    /** .go 条目的完整包路径:module 名 + 归档内目录(go.mod 视为位于归档根)。 */
    static String goPackageForEntry(String entryName, String goModule) {
        String dir = entryName;
        int slash = dir.lastIndexOf('/');
        dir = slash >= 0 ? dir.substring(0, slash) : "";
        String module = goModule == null || goModule.trim().isEmpty() ? "" : goModule.trim();
        if (module.isEmpty()) {
            return dir.isEmpty() ? "main" : dir;
        }
        return dir.isEmpty() ? module : module + "/" + dir;
    }

    private void markRunning(long projectId, String fileUuid, String artifactSha, String backend,
                             CodeStoreImportState existing) {
        CodeStoreImportState state = existing != null ? existing : new CodeStoreImportState();
        state.setProjectId(projectId);
        state.setFileUuid(fileUuid);
        state.setArtifactSha256(artifactSha);
        state.setStatus(CodeStoreImportState.STATUS_RUNNING);
        state.setBlobBackend(backend);
        state.setErrorMessage(null);
        state.setStartedAt(new Date());
        importStateRepository.save(state);
    }

    private void persistState(long projectId, String fileUuid, String artifactSha, String status, String backend,
                              int entryCount, long blockCount, long bytesTotal, String error) {
        CodeStoreImportState state = importStateRepository.findById(projectId).orElseGet(CodeStoreImportState::new);
        state.setProjectId(projectId);
        state.setFileUuid(fileUuid);
        state.setArtifactSha256(artifactSha);
        state.setStatus(status);
        state.setBlobBackend(backend);
        state.setEntryCount(entryCount);
        state.setBlockCount((int) Math.min(blockCount, Integer.MAX_VALUE));
        state.setBytesTotal(bytesTotal);
        state.setErrorMessage(error);
        importStateRepository.save(state);
    }

    private ImportResult failAndPersist(long projectId, String fileUuid, String message) {
        persistState(projectId, fileUuid, null, CodeStoreImportState.STATUS_FAILED,
                blobStoreFactory.active().backend(), 0, 0, 0, message);
        return ImportResult.failed(message);
    }

    /** 版本 GC(v2.1):索引层保留最近 max-versions 个 fileUuid(当前 + 历史);blob 内容寻址跨版本复用不删。 */
    private void gcOldVersions(long projectId, String currentFileUuid) {
        List<Object[]> versions = sourceFileRepository.findRecentFileUuids(projectId);
        Set<String> keep = new LinkedHashSet<>();
        keep.add(currentFileUuid);
        for (Object[] v : versions) {
            if (keep.size() >= maxVersions) {
                break;
            }
            if (v[0] != null) {
                keep.add(String.valueOf(v[0]));
            }
        }
        if (keep.size() < versions.size() + 1) {
            // 只有存在超出窗口的旧版本时才执行删除
            Set<String> all = new LinkedHashSet<>();
            for (Object[] v : versions) {
                if (v[0] != null) {
                    all.add(String.valueOf(v[0]));
                }
            }
            if (all.size() + (all.contains(currentFileUuid) ? 0 : 1) <= keep.size()) {
                return;
            }
        }
        log.info("版本 GC projectId={} keep={} of {}", projectId, keep, versions.size());
        sourceFileRepository.deleteByProjectIdAndFileUuidNotIn(projectId, keep);
        methodBlockRepository.deleteByProjectIdAndFileUuidNotIn(projectId, keep);
    }

    /** 与 ProjectArchiveSession.resolveArtifactPath 同语义:先精确名,再 fileUuid 前缀扫描。 */
    private Path resolveArtifactPath(String fileUuid) {
        Path exact = Paths.get(uploadFilePath, fileUuid);
        if (Files.isRegularFile(exact)) {
            return exact;
        }
        Path root = Paths.get(uploadFilePath);
        if (!Files.isDirectory(root)) {
            return null;
        }
        final String prefix = fileUuid.endsWith(".") ? fileUuid : fileUuid + ".";
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(root)) {
            for (Path candidate : stream) {
                if (Files.isRegularFile(candidate)
                        && candidate.getFileName().toString().startsWith(prefix)) {
                    return candidate;
                }
            }
        } catch (Exception e) {
            log.warn("扫描上传目录失败 {}: {}", uploadFilePath, e.getMessage());
        }
        return null;
    }

    private String sha256OfFile(Path file) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            try (java.io.InputStream in = Files.newInputStream(file)) {
                byte[] buffer = new byte[65536];
                int read;
                while ((read = in.read(buffer)) != -1) {
                    digest.update(buffer, 0, read);
                }
            }
            StringBuilder sb = new StringBuilder();
            for (byte b : digest.digest()) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (Exception e) {
            log.warn("计算归档 sha256 失败 {}: {}", file, e.getMessage());
            return null;
        }
    }

    /** 版本排序辅助(供 GC 查询结果断言排序,当前实现依赖 @Query order by)。 */
    static Comparator<Object[]> recentVersionOrder() {
        return (a, b) -> Long.compare(((Date) b[1]).getTime(), ((Date) a[1]).getTime());
    }
}
