package com.codeaudit.code_audit_backend.audit.ai.rag;

import com.codeaudit.code_audit_backend.audit.report.RagArchivePathFilter;
import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveZips;

@Service
@Slf4j
public class LocalRagIndexService {

    private static final int CHUNK_SIZE = 800;
    private static final int CHUNK_OVERLAP = 80;
    // B3：配额从全局 12000 提到 50000（覆盖 Nacos 级后端仓库不再整模块截断）；
    // 前端资源默认整体排除（rag.index.include-frontend=false），排除清单写入
    // LocalRagIndex.excludedFiles 对 status 可见——消除静默截断。
    private static final int MAX_CHUNKS = 50000;
    private static final int MAX_EXCLUDED_LISTED = 1000;
    private static final int MAX_FILE_BYTES = 200 * 1024;
    private static final Set<String> TEXT_EXT = new HashSet<String>(Arrays.asList(
            "java", "xml", "yml", "yaml", "md", "txt", "properties", "json",
            "php", "go", "js", "ts", "sql", "py", "jsp", "html", "css"
    ));
    /** 文件入索引优先级（数值小者优先）：后端源码 > 配置 > 文档 > 前端资源 > 其他。 */
    private static final Set<String> BACKEND_SOURCE_EXT = new HashSet<String>(Arrays.asList(
            "java", "php", "go", "py", "cs", "jsp", "kt", "rb", "scala"
    ));
    private static final Set<String> FRONTEND_ASSET_EXT = new HashSet<String>(Arrays.asList(
            "js", "ts", "jsx", "tsx", "vue", "css", "scss", "less", "html", "json"
    ));

    private final LocalRagIndexStore indexStore;
    private final ProjectConfigService projectConfigService;
    private final LocalRagEmbeddingService embeddingService;

    @Value("${uploadFilePath:${user.dir}/uploads/}")
    private String uploadFilePath;

    /** B3：前端资源默认不入索引（体积大、检索价值低；开启后按优先级参与配额竞争）。 */
    @Value("${rag.index.include-frontend:false}")
    private boolean includeFrontend;

    public LocalRagIndexService(LocalRagIndexStore indexStore, ProjectConfigService projectConfigService,
                                LocalRagEmbeddingService embeddingService) {
        this.indexStore = indexStore;
        this.projectConfigService = projectConfigService;
        this.embeddingService = embeddingService;
    }

    public interface ProgressListener {
        void status(String status, String message);

        void progress(int percentage, String message);
    }

    public LocalRagIndex status(Long projectId) {
        return indexStore.load(projectId);
    }

    public boolean exists(Long projectId) {
        return indexStore.exists(projectId);
    }

    public boolean delete(Long projectId) {
        return indexStore.delete(projectId);
    }

    public LocalRagIndex build(Long projectId, ProgressListener progress) throws IOException {
        if (projectId == null) {
            throw new IOException("projectId 不能为空");
        }
        emit(progress, "scanning", "扫描项目源码与文档", 5);
        Path archive = resolveArchive(projectId);
        List<NamedText> files = new ArrayList<NamedText>();
        if (archive != null && Files.exists(archive)) {
            if (Files.isDirectory(archive)) {
                collectDirectory(archive, archive, files);
            } else {
                collectZip(archive, files);
            }
        }
        // 工作流 C5：kb-<projectId>.md 遗留读取已移除——该文件无写入方（历史遗留只读），
        // 项目知识统一走 project_knowledge 表的确定性注入，不再混入 embedding 索引
        emit(progress, "chunking", "已读取 " + files.size() + " 个文本文件，开始分块", 35);
        // B3：前端资源默认排除，排除清单可见（配额截断的文件也记入清单）
        List<String> excludedFiles = new ArrayList<String>();
        if (!includeFrontend) {
            java.util.Iterator<NamedText> it = files.iterator();
            while (it.hasNext()) {
                NamedText file = it.next();
                if ("frontend".equals(RagStructureAwareChunker.kindOf(file.path))) {
                    it.remove();
                    if (excludedFiles.size() < MAX_EXCLUDED_LISTED) {
                        excludedFiles.add(file.path);
                    }
                }
            }
        }
        // 配额截断前的稳定排序：后端源码优先入索引（同优先级保持遍历原序）。
        // 否则字母序靠前的目录会先耗尽 MAX_CHUNKS 配额，把鉴权/核心后端模块
        // 挤出索引，导致对话审计 rag_search 检索不到。
        java.util.Collections.sort(files, new java.util.Comparator<NamedText>() {
            @Override
            public int compare(NamedText a, NamedText b) {
                return Integer.compare(fileIndexPriority(a.path), fileIndexPriority(b.path));
            }
        });
        List<LocalRagChunk> chunks = new ArrayList<LocalRagChunk>();
        int fileCount = 0;
        boolean quotaExhausted = false;
        for (NamedText file : files) {
            if (quotaExhausted) {
                if (excludedFiles.size() < MAX_EXCLUDED_LISTED) {
                    excludedFiles.add(file.path);
                }
                continue;
            }
            fileCount++;
            // B1：结构感知切块（行窗口 + 边界吸附），块携带起止行号/符号/类别/语言
            String lang = RagStructureAwareChunker.langOf(file.path);
            String kind = RagStructureAwareChunker.kindOf(file.path);
            List<RagStructureAwareChunker.Piece> pieces = RagStructureAwareChunker.chunk(file.text, lang);
            for (int i = 0; i < pieces.size(); i++) {
                if (chunks.size() >= MAX_CHUNKS) {
                    quotaExhausted = true;
                    break;
                }
                RagStructureAwareChunker.Piece piece = pieces.get(i);
                LocalRagChunk chunk = new LocalRagChunk(file.path + "#" + i, file.path, piece.text);
                chunk.setStartLine(Integer.valueOf(piece.startLine));
                chunk.setEndLine(Integer.valueOf(piece.endLine));
                chunk.setSymbols(RagStructureAwareChunker.extractSymbols(piece.text));
                chunk.setKind(kind);
                chunk.setLang(lang);
                chunks.add(chunk);
            }
        }
        LocalRagIndex index = new LocalRagIndex();
        index.setProjectId(projectId);
        index.setUpdatedAt(Instant.now().toString());
        index.setFileCount(fileCount);
        index.setChunkCount(chunks.size());
        index.setIndexVersion(Integer.valueOf(2));
        index.setExcludedFiles(excludedFiles);
        applyProviderEmbeddings(chunks, progress, projectId);
        index.setEmbeddingSource(embeddingService != null ? embeddingService.preferredSource() : LocalRagEmbeddingService.SOURCE_HASH);
        index.setEmbeddingModel(embeddingService != null ? embeddingService.embeddingModelName(projectId) : "hash");
        index.setChunks(chunks);
        emit(progress, "writing", "写入本地索引 " + chunks.size() + " 块", 85);
        indexStore.save(index);
        emit(progress, "done", "本地索引完成", 100);
        return index;
    }

    public int previewFileCount(Long projectId) {
        try {
            Path archive = resolveArchive(projectId);
            if (archive == null || !Files.exists(archive)) {
                return 0;
            }
            List<NamedText> files = new ArrayList<NamedText>();
            if (Files.isDirectory(archive)) {
                collectDirectory(archive, archive, files);
            } else {
                collectZip(archive, files);
            }
            return files.size();
        } catch (Exception e) {
            return 0;
        }
    }

    private void applyProviderEmbeddings(List<LocalRagChunk> chunks, ProgressListener progress, Long projectId) {
        if (embeddingService == null || chunks == null || chunks.isEmpty()) {
            return;
        }
        emit(progress, "embedding", "计算同源 embedding（失败则回退哈希）", 70);
        // 压缩/构建产物（无换行长行）跳过向量：GLM embeddings 对高 token 密度
        // 压缩文本报 HTTP 400 code=1210（800→400 字符截断仍触发），且其语义
        // 价值低（关键词已可检索）——置空向量由检索侧哈希兜底，不再消耗配额。
        List<String> texts = new ArrayList<String>(chunks.size());
        int skippedMinified = 0;
        for (int i = 0; i < chunks.size(); i++) {
            String text = chunks.get(i).getText();
            if (isMinifiedText(text)) {
                texts.add(null);
                skippedMinified++;
            } else {
                texts.add(text);
            }
        }
        if (skippedMinified > 0) {
            log.info("RAG 索引构建跳过压缩产物向量 projectId={} skipped={}/{}", projectId, skippedMinified, chunks.size());
        }
        List<float[]> vectors = embeddingService.embedTextsSkipNulls(texts, projectId);
        if (vectors == null || vectors.size() != chunks.size()) {
            return;
        }
        for (int i = 0; i < chunks.size(); i++) {
            if (vectors.get(i) != null) {
                chunks.get(i).setEmbedding(vectors.get(i));
            }
        }
    }

    /** 压缩/构建产物判定：存在 ≥400 字符的无换行长行（源代码正常换行，压缩代码单行超长）。 */
    private static boolean isMinifiedText(String text) {
        if (text == null) {
            return false;
        }
        int lineLen = 0;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '\n' || c == '\r') {
                lineLen = 0;
                continue;
            }
            lineLen++;
            if (lineLen >= 400) {
                return true;
            }
        }
        return false;
    }

    private Path resolveArchive(Long projectId) {
        try {
            ProjectConfig cfg = projectConfigService.getProjectConfigEntityByProjectId(projectId);
            if (cfg == null || cfg.getFileUuid() == null || cfg.getFileUuid().trim().isEmpty()) {
                return null;
            }
            return Paths.get(uploadFilePath, cfg.getFileUuid().trim());
        } catch (Exception e) {
            log.warn("解析项目归档失败 projectId={}: {}", projectId, e.getMessage());
            return null;
        }
    }

    private void collectDirectory(Path root, Path current, List<NamedText> out) throws IOException {
        if (!Files.isDirectory(current)) {
            return;
        }
        DirectoryStream<Path> stream = Files.newDirectoryStream(current);
        try {
            for (Path child : stream) {
                String rel = root.relativize(child).toString().replace('\\', '/');
                if (RagArchivePathFilter.isBlacklisted(rel)) {
                    continue;
                }
                if (Files.isDirectory(child)) {
                    collectDirectory(root, child, out);
                } else if (isTextFile(rel) && Files.size(child) <= MAX_FILE_BYTES) {
                    out.add(new NamedText(rel, readLimited(child)));
                }
            }
        } finally {
            stream.close();
        }
    }

    private void collectZip(Path zipPath, List<NamedText> out) throws IOException {
        ZipFile zip = ArchiveZips.open(zipPath.toFile());
        try {
            java.util.Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                if (entry.isDirectory() || RagArchivePathFilter.isBlacklisted(entry.getName())) {
                    continue;
                }
                if (!isTextFile(entry.getName()) || entry.getSize() > MAX_FILE_BYTES) {
                    continue;
                }
                InputStream in = zip.getInputStream(entry);
                try {
                    out.add(new NamedText(entry.getName().replace('\\', '/'), readStream(in)));
                } finally {
                    in.close();
                }
            }
        } finally {
            zip.close();
        }
    }

    /** 入索引优先级数值：0 后端源码 / 1 配置与 SQL / 2 文档 / 3 前端资源 / 4 其他。 */
    private static int fileIndexPriority(String path) {
        int dot = path.lastIndexOf('.');
        String ext = dot < 0 || dot == path.length() - 1
                ? "" : path.substring(dot + 1).toLowerCase(Locale.ROOT);
        if (BACKEND_SOURCE_EXT.contains(ext)) {
            return 0;
        }
        if ("properties".equals(ext) || "yml".equals(ext) || "yaml".equals(ext)
                || "xml".equals(ext) || "sql".equals(ext) || "conf".equals(ext)) {
            return 1;
        }
        if ("md".equals(ext) || "txt".equals(ext)) {
            return 2;
        }
        if (FRONTEND_ASSET_EXT.contains(ext)) {
            return 3;
        }
        return 4;
    }

    private static boolean isTextFile(String path) {
        int dot = path.lastIndexOf('.');
        if (dot < 0 || dot == path.length() - 1) {
            return false;
        }
        String ext = path.substring(dot + 1).toLowerCase(Locale.ROOT);
        return TEXT_EXT.contains(ext);
    }

    private static String readLimited(Path file) throws IOException {
        byte[] bytes = Files.readAllBytes(file);
        if (bytes.length > MAX_FILE_BYTES) {
            byte[] cut = new byte[MAX_FILE_BYTES];
            System.arraycopy(bytes, 0, cut, 0, MAX_FILE_BYTES);
            bytes = cut;
        }
        return new String(bytes, detectCharset(bytes));
    }

    private static String readStream(InputStream in) throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        byte[] chunk = new byte[4096];
        int n;
        int total = 0;
        while ((n = in.read(chunk)) > 0 && total < MAX_FILE_BYTES) {
            int write = Math.min(n, MAX_FILE_BYTES - total);
            buffer.write(chunk, 0, write);
            total += write;
        }
        byte[] bytes = buffer.toByteArray();
        return new String(bytes, detectCharset(bytes));
    }

    private static Charset detectCharset(byte[] bytes) {
        if (bytes != null && bytes.length >= 3
                && (bytes[0] & 0xFF) == 0xEF && (bytes[1] & 0xFF) == 0xBB && (bytes[2] & 0xFF) == 0xBF) {
            return StandardCharsets.UTF_8;
        }
        return StandardCharsets.UTF_8;
    }

    private static void emit(ProgressListener progress, String status, String message, int percentage) {
        if (progress == null) {
            return;
        }
        progress.status(status, message);
        progress.progress(percentage, message);
    }

    private static final class NamedText {
        final String path;
        final String text;

        NamedText(String path, String text) {
            this.path = path;
            this.text = text == null ? "" : text;
        }
    }
}
