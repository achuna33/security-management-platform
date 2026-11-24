package com.codeaudit.code_audit_backend.audit.ai;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-227 / W2（INV-P7）：制品配置清单段——巡检与命中缺陷两条轨道共用。清单为空时给
 * "制品内无配置文件"的排除性证据（配置态不在制品内，不可凭猜测）。
 */
class ArtifactConfigSectionsTest {

    @TempDir
    Path tempDir;

    private Path zip(String name, String... entries) throws Exception {
        Path artifact = tempDir.resolve(name);
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(artifact))) {
            for (int i = 0; i < entries.length; i += 2) {
                zos.putNextEntry(new ZipEntry(entries[i]));
                zos.write(entries[i + 1].getBytes(StandardCharsets.UTF_8));
                zos.closeEntry();
            }
        }
        return artifact;
    }

    @Test
    void 制品内有配置文件时清单段列出路径_附在提示词末尾() throws Exception {
        zip("with-cfg.zip", "src/main/java/App.java", "class App {}",
                "src/main/resources/application.yml", "mall:\n  console:\n    area-patterns: /api/console/**\n");
        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), "with-cfg.zip", null)) {
            String prompt = ArtifactConfigSections.append("基础提示词", session);

            assertTrue(prompt.startsWith("基础提示词"), "原提示词保持在前");
            assertTrue(prompt.contains("<artifact_config_files>"));
            assertTrue(prompt.contains("src/main/resources/application.yml"), prompt);
            assertFalse(prompt.contains("制品内无配置文件"));
        }
    }

    @Test
    void 制品内无配置文件时给出排除性证据() throws Exception {
        zip("no-cfg.zip", "src/main/java/App.java", "class App {}");
        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), "no-cfg.zip", null)) {
            String prompt = ArtifactConfigSections.append("基础提示词", session);

            assertTrue(prompt.contains("制品内无配置文件"), prompt);
            assertTrue(prompt.contains("不可作为判定依据"), prompt);
        }
    }

    @Test
    void 归档不可用时提示词原样返回() {
        assertEquals("基础提示词", ArtifactConfigSections.append("基础提示词", null));
    }
}
