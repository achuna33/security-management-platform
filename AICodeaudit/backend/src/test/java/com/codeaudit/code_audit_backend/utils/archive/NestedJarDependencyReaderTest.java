package com.codeaudit.code_audit_backend.utils.archive;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class NestedJarDependencyReaderTest {

    @Test
    void collectDependenciesRejectsOversizedNestedArchiveEntry() throws Exception {
        byte[] archive = zipWithEntry("BOOT-INF/lib/huge.jar", new byte[16]);

        IOException error = assertThrows(
                IOException.class,
                () -> NestedJarDependencyReader.collectDependencies(
                        new ByteArrayInputStream(archive),
                        "app.jar",
                        2,
                        8,
                        64L));

        assertTrue(error.getMessage().contains("entry exceeds max size"));
    }

    @Test
    void collectDependenciesRejectsPomPropertiesOverTotalBudget() throws Exception {
        byte[] archive = zipWithEntry(
                "META-INF/maven/com.acme/app/pom.properties",
                "groupId=com.acme\nartifactId=app\nversion=1.0.0\n".getBytes(StandardCharsets.UTF_8));

        IOException error = assertThrows(
                IOException.class,
                () -> NestedJarDependencyReader.collectDependencies(
                        new ByteArrayInputStream(archive),
                        "app.jar",
                        1,
                        128,
                        10L));

        assertTrue(error.getMessage().contains("total max size"));
    }

    @Test
    void collectDependenciesStillReadsSmallPomProperties() throws Exception {
        byte[] archive = zipWithEntry(
                "META-INF/maven/a/b/pom.properties",
                "groupId=a\nartifactId=b\nversion=1\n".getBytes(StandardCharsets.UTF_8));

        List<com.codeaudit.code_audit_backend.component.ResolvedDependency> deps =
                NestedJarDependencyReader.collectDependencies(
                        new ByteArrayInputStream(archive),
                        "app.jar",
                        1,
                        128,
                        128L);

        assertEquals(1, deps.size());
        assertEquals("a:b", deps.get(0).getPackageName());
    }

    @Test
    void collectDependenciesDoesNotChargeNestedJarsAgainstTotalBudget() throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(out)) {
            for (int i = 0; i < 4; i++) {
                ByteArrayOutputStream nested = new ByteArrayOutputStream();
                try (ZipOutputStream nz = new ZipOutputStream(nested)) {
                    nz.putNextEntry(new ZipEntry("META-INF/maven/com.acme/lib" + i + "/pom.properties"));
                    nz.write(("groupId=com.acme\nartifactId=lib" + i + "\nversion=1.0." + i + "\n")
                            .getBytes(StandardCharsets.UTF_8));
                    nz.closeEntry();
                    nz.putNextEntry(new ZipEntry("classes.bin"));
                    nz.write(new byte[200]);
                    nz.closeEntry();
                }
                zos.putNextEntry(new ZipEntry("BOOT-INF/lib/lib" + i + "-1.0." + i + ".jar"));
                zos.write(nested.toByteArray());
                zos.closeEntry();
            }
        }

        // 嵌套 JAR 本体合计远超 300；仅 pom.properties 计入总预算时应成功
        List<com.codeaudit.code_audit_backend.component.ResolvedDependency> deps =
                NestedJarDependencyReader.collectDependencies(
                        new ByteArrayInputStream(out.toByteArray()),
                        "app.jar",
                        2,
                        4096,
                        300L);

        assertEquals(4, deps.size());
    }

    private byte[] zipWithEntry(String name, byte[] bytes) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(out)) {
            zos.putNextEntry(new ZipEntry(name));
            zos.write(bytes);
            zos.closeEntry();
        }
        return out.toByteArray();
    }
}
