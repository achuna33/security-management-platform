package com.codeaudit.code_audit_backend.audit.ai.rag;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.filter.SimplePropertyPreFilter;
import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;

@Slf4j
@Component
public class LocalRagIndexStore {

    /**
     * 已加载索引缓存（A3）：原实现每次检索全量重读 index.json + fastjson 解析
     * （万级 chunk 时数十 MB/次）。容量 8 项目；save 覆盖新值、delete 失效。
     * 缓存共享实例仅被只读消费（检索器/status），不缓存「文件不存在」结果
     * （缺失路径只做一次 isRegularFile 检查，代价可忽略）。
     */
    private final Cache<Long, LocalRagIndex> cache = Caffeine.newBuilder().maximumSize(8).build();

    /** 向量序列化排除过滤器（B2）：index.json 不再内嵌 float 数组——千级维度下
     *  JSON 数字数组会把单项目索引膨胀到几十 MB 且逐检索重解析；向量改存 index.vec 二进制。 */
    private static final SimplePropertyPreFilter EMBEDDING_EXCLUDED =
            new SimplePropertyPreFilter(LocalRagChunk.class);

    static {
        EMBEDDING_EXCLUDED.getExcludes().add("embedding");
    }

    @Value("${uploadFilePath:${user.dir}/uploads/}")
    private String uploadFilePath;

    public Path indexPath(Long projectId) {
        return Paths.get(uploadFilePath, "rag", String.valueOf(projectId), "index.json");
    }

    public Path vectorPath(Long projectId) {
        return Paths.get(uploadFilePath, "rag", String.valueOf(projectId), "index.vec");
    }

    public LocalRagIndex load(Long projectId) {
        LocalRagIndex cached = cache.getIfPresent(projectId);
        if (cached != null) {
            return cached;
        }
        Path path = indexPath(projectId);
        if (!Files.isRegularFile(path)) {
            return null;
        }
        try {
            byte[] bytes = Files.readAllBytes(path);
            LocalRagIndex index =
                    JSON.parseObject(new String(bytes, StandardCharsets.UTF_8), LocalRagIndex.class);
            if (index != null) {
                attachVectorSidecar(projectId, index);
                cache.put(projectId, index);
            }
            return index;
        } catch (IOException e) {
            return null;
        }
    }

    public void save(LocalRagIndex index) throws IOException {
        if (index == null || index.getProjectId() == null) {
            return;
        }
        Path path = indexPath(index.getProjectId());
        Files.createDirectories(path.getParent());
        writeVectorSidecar(index);
        byte[] bytes = JSON.toJSONString(index, EMBEDDING_EXCLUDED).getBytes(StandardCharsets.UTF_8);
        Files.write(path, bytes);
        cache.put(index.getProjectId(), index);
    }

    public boolean delete(Long projectId) {
        Path path = indexPath(projectId);
        try {
            boolean gone = Files.deleteIfExists(path);
            Files.deleteIfExists(vectorPath(projectId));
            Path dir = path.getParent();
            if (dir != null && Files.isDirectory(dir)) {
                try {
                    Files.delete(dir);
                } catch (IOException ignored) {
                    // 目录非空则保留
                }
            }
            cache.invalidate(projectId);
            return gone;
        } catch (IOException e) {
            return false;
        }
    }

    public boolean exists(Long projectId) {
        return Files.isRegularFile(indexPath(projectId));
    }

    /**
     * B2 向量外存写：index.vec = [formatVersion=2][dim][chunkCount][flags…][floats…]。
     * 无向量项目不写 sidecar（读侧按缺失处理，检索哈希兜底）。
     */
    private void writeVectorSidecar(LocalRagIndex index) throws IOException {
        List<LocalRagChunk> chunks = index.getChunks();
        Path vecPath = vectorPath(index.getProjectId());
        if (chunks == null || chunks.isEmpty()) {
            Files.deleteIfExists(vecPath);
            return;
        }
        int dim = 0;
        int withVector = 0;
        for (LocalRagChunk chunk : chunks) {
            float[] embedding = chunk.getEmbedding();
            if (embedding != null && embedding.length > 0) {
                dim = embedding.length;
                withVector++;
            }
        }
        if (withVector == 0) {
            Files.deleteIfExists(vecPath);
            return;
        }
        DataOutputStream out = new DataOutputStream(
                new BufferedOutputStream(Files.newOutputStream(vecPath)));
        try {
            out.writeInt(2);
            out.writeInt(dim);
            out.writeInt(chunks.size());
            for (LocalRagChunk chunk : chunks) {
                out.writeBoolean(chunk.getEmbedding() != null && chunk.getEmbedding().length > 0);
            }
            for (LocalRagChunk chunk : chunks) {
                float[] embedding = chunk.getEmbedding();
                if (embedding == null || embedding.length == 0) {
                    continue;
                }
                for (float value : embedding) {
                    out.writeFloat(value);
                }
            }
        } finally {
            out.close();
        }
    }

    /** B2 向量外存读：sidecar 与 chunk 数对齐才回填；缺失/不匹配保留 null（哈希兜底）。 */
    private void attachVectorSidecar(Long projectId, LocalRagIndex index) {
        List<LocalRagChunk> chunks = index.getChunks();
        if (chunks == null || chunks.isEmpty()) {
            return;
        }
        Path vecPath = vectorPath(projectId);
        if (!Files.isRegularFile(vecPath)) {
            // v1 旧索引向量内嵌于 JSON，无 sidecar 属正常；v2 索引缺 sidecar 记告警
            if (index.getIndexVersion() != null && index.getIndexVersion() >= 2) {
                log.warn("[RagIndexStore] v2 索引缺少向量 sidecar（检索将哈希兜底，建议重建）projectId={}",
                        projectId);
            }
            return;
        }
        try {
            DataInputStream in = new DataInputStream(
                    new BufferedInputStream(Files.newInputStream(vecPath)));
            try {
                int formatVersion = in.readInt();
                int dim = in.readInt();
                int count = in.readInt();
                if (formatVersion != 2 || dim <= 0 || count != chunks.size()) {
                    log.warn("[RagIndexStore] 向量 sidecar 头不匹配（忽略）projectId={} dim={} count={}/{}",
                            projectId, dim, count, chunks.size());
                    return;
                }
                boolean[] flags = new boolean[count];
                for (int i = 0; i < count; i++) {
                    flags[i] = in.readBoolean();
                }
                for (int i = 0; i < count; i++) {
                    if (!flags[i]) {
                        continue;
                    }
                    float[] embedding = new float[dim];
                    for (int j = 0; j < dim; j++) {
                        embedding[j] = in.readFloat();
                    }
                    chunks.get(i).setEmbedding(embedding);
                }
            } finally {
                in.close();
            }
        } catch (Exception e) {
            log.warn("[RagIndexStore] 向量 sidecar 读取失败（检索将哈希兜底）projectId={}：{}",
                    projectId, e.getMessage());
        }
    }
}
