package com.codeaudit.code_audit_backend.audit.php;

import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.io.FileInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.stream.Stream;
import static com.codeaudit.code_audit_backend.utils.archive.ZipEntryCharsets.ZIP_ENTRY_NAMES;

@Component
@Slf4j
public class PhpProjectDetector {

    private static final int PHP_FILE_THRESHOLD = 5;
    private static final int COMPOSER_PREVIEW_BYTES = 65536;

    public PhpProjectDetectionResult detect(Path artifactPath) {
        if (artifactPath == null || !Files.exists(artifactPath)) {
            return PhpProjectDetectionResult.none();
        }
        try {
            MutableSignals signals = Files.isDirectory(artifactPath)
                    ? scanDirectory(artifactPath)
                    : scanArchive(artifactPath);
            return signals.toResult();
        } catch (IOException e) {
            log.warn("[PhpProjectDetector] PHP 项目识别失败 artifact={} msg={}",
                    artifactPath, e.getMessage());
            return PhpProjectDetectionResult.none();
        }
    }

    private MutableSignals scanDirectory(Path root) throws IOException {
        MutableSignals signals = new MutableSignals();
        try (Stream<Path> paths = Files.walk(root)) {
            java.util.Iterator<Path> iterator = paths.filter(Files::isRegularFile).iterator();
            while (iterator.hasNext()) {
                Path file = iterator.next();
                String relative = root.relativize(file).toString().replace('\\', '/');
                byte[] preview = shouldReadPreview(relative)
                        ? readPreview(file)
                        : null;
                signals.accept(relative, preview);
            }
        }
        return signals;
    }

    private MutableSignals scanArchive(Path archivePath) throws IOException {
        MutableSignals signals = new MutableSignals();
        ZipInputStream zis = new ZipInputStream(new FileInputStream(archivePath.toFile()), ZIP_ENTRY_NAMES);
        try {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                String name = entry.getName().replace('\\', '/');
                if (entry.isDirectory() || !StringUtils.hasText(name)) {
                    zis.closeEntry();
                    continue;
                }
                byte[] preview = shouldReadPreview(name)
                        ? readPreview(zis)
                        : null;
                signals.accept(name, preview);
                zis.closeEntry();
            }
        } finally {
            zis.close();
        }
        return signals;
    }

    private boolean shouldReadPreview(String path) {
        if (!StringUtils.hasText(path)) {
            return false;
        }
        String lower = path.toLowerCase(Locale.ROOT);
        return lower.endsWith("composer.json")
                || lower.endsWith("/composer.json")
                || lower.endsWith(".php");
    }

    private byte[] readPreview(Path file) throws IOException {
        long size = Files.size(file);
        int limit = (int) Math.min(size, COMPOSER_PREVIEW_BYTES);
        byte[] bytes = new byte[limit];
        java.io.InputStream in = Files.newInputStream(file);
        try {
            int offset = 0;
            while (offset < limit) {
                int read = in.read(bytes, offset, limit - offset);
                if (read < 0) {
                    break;
                }
                offset += read;
            }
            if (offset == limit) {
                return bytes;
            }
            byte[] trimmed = new byte[offset];
            System.arraycopy(bytes, 0, trimmed, 0, offset);
            return trimmed;
        } finally {
            in.close();
        }
    }

    private byte[] readPreview(ZipInputStream zis) throws IOException {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        byte[] buffer = new byte[4096];
        int remaining = COMPOSER_PREVIEW_BYTES;
        while (remaining > 0) {
            int read = zis.read(buffer, 0, Math.min(buffer.length, remaining));
            if (read < 0) {
                break;
            }
            out.write(buffer, 0, read);
            remaining -= read;
        }
        return out.toByteArray();
    }

    private static final class MutableSignals {
        private int phpFileCount;
        private boolean composerPresent;
        private final Set<String> matchedSignals = new LinkedHashSet<String>();

        void accept(String rawPath, byte[] preview) {
            if (!StringUtils.hasText(rawPath)) {
                return;
            }
            String path = stripArchiveRoot(rawPath.trim().replace('\\', '/'));
            String lower = path.toLowerCase(Locale.ROOT);
            if (lower.endsWith(".php")) {
                phpFileCount++;
            }
            if ("composer.json".equals(lower) || lower.endsWith("/composer.json")) {
                composerPresent = true;
                matchedSignals.add("composer.json");
                inspectComposer(preview);
            }
            if ("artisan".equals(lower) || lower.endsWith("/artisan")
                    || lower.startsWith("routes/") || lower.contains("/routes/web.php")
                    || lower.contains("/routes/api.php")) {
                matchedSignals.add("laravel-layout");
            }
            if ("think".equals(lower) || lower.endsWith("/think")
                    || lower.startsWith("application/")
                    || lower.contains("/application/")
                    || lower.contains("thinkphp")) {
                matchedSignals.add("thinkphp-layout");
            }
            if ("symfony.lock".equals(lower) || lower.endsWith("/symfony.lock")
                    || "bin/console".equals(lower) || lower.endsWith("/bin/console")) {
                matchedSignals.add("symfony-layout");
            }
            if (lower.contains("/yii") || lower.endsWith("yii")
                    || lower.contains("yiisoft/yii")) {
                matchedSignals.add("yii-layout");
            }
            if ("spark".equals(lower) || lower.endsWith("/spark")
                    || lower.contains("system/codeigniter")
                    || lower.contains("codeigniter")) {
                matchedSignals.add("codeigniter-layout");
            }
        }

        PhpProjectDetectionResult toResult() {
            boolean phpProject = composerPresent || phpFileCount >= PHP_FILE_THRESHOLD;
            PhpFrameworkProfile framework = resolveFramework();
            return PhpProjectDetectionResult.builder()
                    .phpProject(phpProject)
                    .framework(phpProject ? framework : PhpFrameworkProfile.NONE)
                    .phpFileCount(phpFileCount)
                    .composerPresent(composerPresent)
                    .matchedSignals(new LinkedHashSet<String>(matchedSignals))
                    .build();
        }

        private PhpFrameworkProfile resolveFramework() {
            if (matchedSignals.contains("laravel-layout") || matchedSignals.contains("laravel-composer")) {
                return PhpFrameworkProfile.LARAVEL;
            }
            if (matchedSignals.contains("thinkphp-layout") || matchedSignals.contains("thinkphp-composer")) {
                return PhpFrameworkProfile.THINKPHP;
            }
            if (matchedSignals.contains("symfony-layout") || matchedSignals.contains("symfony-composer")) {
                return PhpFrameworkProfile.SYMFONY;
            }
            if (matchedSignals.contains("yii-layout") || matchedSignals.contains("yii-composer")) {
                return PhpFrameworkProfile.YII;
            }
            if (matchedSignals.contains("codeigniter-layout")
                    || matchedSignals.contains("codeigniter-composer")) {
                return PhpFrameworkProfile.CODEIGNITER;
            }
            return PhpFrameworkProfile.NONE;
        }

        private void inspectComposer(byte[] preview) {
            if (preview == null || preview.length == 0) {
                return;
            }
            String text = new String(preview, StandardCharsets.UTF_8).toLowerCase(Locale.ROOT);
            if (text.contains("laravel/framework")) {
                matchedSignals.add("laravel-composer");
            }
            if (text.contains("topthink/framework") || text.contains("topthink/think")) {
                matchedSignals.add("thinkphp-composer");
            }
            if (text.contains("symfony/framework-bundle") || text.contains("symfony/symfony")) {
                matchedSignals.add("symfony-composer");
            }
            if (text.contains("yiisoft/yii2")) {
                matchedSignals.add("yii-composer");
            }
            if (text.contains("codeigniter4/framework") || text.contains("codeigniter/framework")) {
                matchedSignals.add("codeigniter-composer");
            }
        }

        private String stripArchiveRoot(String path) {
            if (!StringUtils.hasText(path)) {
                return "";
            }
            String normalized = path;
            while (normalized.startsWith("./")) {
                normalized = normalized.substring(2);
            }
            return normalized;
        }
    }
}
