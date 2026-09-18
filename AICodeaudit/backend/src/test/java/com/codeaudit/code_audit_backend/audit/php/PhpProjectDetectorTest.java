package com.codeaudit.code_audit_backend.audit.php;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PhpProjectDetectorTest {

    private final PhpProjectDetector detector = new PhpProjectDetector();

    @TempDir
    Path tempDir;

    @Test
    void detectsLaravelDirectoryProject() throws IOException {
        Files.createDirectories(tempDir.resolve("routes"));
        Files.createDirectories(tempDir.resolve("app/Http/Controllers"));
        Files.write(tempDir.resolve("composer.json"),
                "{\"require\":{\"laravel/framework\":\"^10.0\"}}".getBytes(StandardCharsets.UTF_8));
        Files.write(tempDir.resolve("artisan"), "<?php".getBytes(StandardCharsets.UTF_8));
        Files.write(tempDir.resolve("routes/web.php"), "<?php".getBytes(StandardCharsets.UTF_8));
        Files.write(tempDir.resolve("app/Http/Controllers/UserController.php"), "<?php".getBytes(StandardCharsets.UTF_8));

        PhpProjectDetectionResult result = detector.detect(tempDir);

        assertTrue(result.isPhpProject());
        assertEquals(PhpFrameworkProfile.LARAVEL, result.getFramework());
        assertTrue(result.isComposerPresent());
    }

    @Test
    void detectsThinkPhpZipProject() throws IOException {
        Path zip = tempDir.resolve("thinkphp.zip");
        ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(zip));
        try {
            addZipEntry(zos, "demo/composer.json", "{\"require\":{\"topthink/framework\":\"^6.0\"}}");
            addZipEntry(zos, "demo/app/controller/Index.php", "<?php");
            addZipEntry(zos, "demo/think", "#!/usr/bin/env php");
        } finally {
            zos.close();
        }

        PhpProjectDetectionResult result = detector.detect(zip);

        assertTrue(result.isPhpProject());
        assertEquals(PhpFrameworkProfile.THINKPHP, result.getFramework());
    }

    @Test
    void rejectsNonPhpDirectory() throws IOException {
        Files.write(tempDir.resolve("README.md"), "hello".getBytes(StandardCharsets.UTF_8));

        PhpProjectDetectionResult result = detector.detect(tempDir);

        assertFalse(result.isPhpProject());
        assertEquals(PhpFrameworkProfile.NONE, result.getFramework());
    }

    @Test
    void detectsCodeIgniterDirectoryProject() throws IOException {
        Files.createDirectories(tempDir.resolve("system/CodeIgniter"));
        Files.write(tempDir.resolve("composer.json"),
                "{\"require\":{\"codeigniter4/framework\":\"^4.5\"}}".getBytes(StandardCharsets.UTF_8));
        Files.write(tempDir.resolve("spark"), "#!/usr/bin/env php".getBytes(StandardCharsets.UTF_8));
        Files.write(tempDir.resolve("app.php"), "<?php".getBytes(StandardCharsets.UTF_8));

        PhpProjectDetectionResult result = detector.detect(tempDir);

        assertTrue(result.isPhpProject());
        assertEquals(PhpFrameworkProfile.CODEIGNITER, result.getFramework());
    }

    private void addZipEntry(ZipOutputStream zos, String name, String content) throws IOException {
        zos.putNextEntry(new ZipEntry(name));
        zos.write(content.getBytes(StandardCharsets.UTF_8));
        zos.closeEntry();
    }
}
