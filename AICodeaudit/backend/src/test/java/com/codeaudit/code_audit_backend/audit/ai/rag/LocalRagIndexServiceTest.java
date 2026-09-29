package com.codeaudit.code_audit_backend.audit.ai.rag;

import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.test.util.ReflectionTestUtils;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class LocalRagIndexServiceTest {

    @TempDir
    Path tempDir;

    @Test
    void buildChunksZipArtifactAndHashesEmbeddings() throws Exception {
        Path zip = tempDir.resolve("artifact.zip");
        ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(zip));
        try {
            zos.putNextEntry(new ZipEntry("src/Login.java"));
            zos.write("public class Login { authenticate user password }".getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
            zos.putNextEntry(new ZipEntry("README.md"));
            zos.write("# project notes".getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        } finally {
            zos.close();
        }

        ProjectConfig cfg = new ProjectConfig();
        cfg.setFileUuid(zip.getFileName().toString());
        ProjectConfigService configs = mock(ProjectConfigService.class);
        when(configs.getProjectConfigEntityByProjectId(Long.valueOf(42L))).thenReturn(cfg);

        LocalRagIndexStore store = new LocalRagIndexStore();
        ReflectionTestUtils.setField(store, "uploadFilePath", tempDir.toString());
        LocalRagEmbeddingService embeddings = new LocalRagEmbeddingService(null, null, null, null);
        LocalRagIndexService service = new LocalRagIndexService(store, configs, embeddings);
        ReflectionTestUtils.setField(service, "uploadFilePath", tempDir.toString());

        LocalRagIndex index = service.build(Long.valueOf(42L), null);
        assertNotNull(index);
        assertTrue(index.getFileCount() >= 2);
        assertTrue(index.getChunkCount() >= 2);
        assertEquals(LocalRagEmbeddingService.SOURCE_HASH, index.getEmbeddingSource());
        boolean sawLogin = false;
        for (LocalRagChunk chunk : index.getChunks()) {
            if (chunk.getPath().contains("Login.java") && chunk.getText().contains("authenticate")) {
                sawLogin = true;
                assertNotNull(chunk.getEmbedding());
                assertEquals(HashedEmbedding.DIM, chunk.getEmbedding().length);
            }
        }
        assertTrue(sawLogin);

        LocalKeywordRagRetriever retriever = new LocalKeywordRagRetriever(store, embeddings);
        assertEquals("src/Login.java", retriever.retrieve(
                new RagQuery(Long.valueOf(42L), "authenticate user", 3, 0.01d)).get(0).getPath());
    }
}
