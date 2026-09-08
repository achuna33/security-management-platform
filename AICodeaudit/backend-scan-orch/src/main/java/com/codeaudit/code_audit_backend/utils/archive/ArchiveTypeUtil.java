package com.codeaudit.code_audit_backend.utils.archive;

import java.nio.file.Path;
import java.util.Locale;

public final class ArchiveTypeUtil {
    private ArchiveTypeUtil() {
    }

    public static ArchiveFormat detectByFilename(String filename) {
        if (filename == null || filename.trim().isEmpty()) {
            return ArchiveFormat.UNKNOWN;
        }
        String lower = filename.toLowerCase(Locale.ROOT);
        if (lower.endsWith(".jar")) return ArchiveFormat.JAR;
        if (lower.endsWith(".zip")) return ArchiveFormat.ZIP;
        if (lower.endsWith(".rar")) return ArchiveFormat.RAR;
        if (lower.endsWith(".war")) return ArchiveFormat.WAR;
        if (lower.endsWith(".ear")) return ArchiveFormat.EAR;
        if (lower.endsWith(".apk")) return ArchiveFormat.APK;
        if (lower.endsWith(".aar")) return ArchiveFormat.AAR;
        return ArchiveFormat.UNKNOWN;
    }

    public static ArchiveFormat detectByPath(Path path) {
        if (path == null || path.getFileName() == null) {
            return ArchiveFormat.UNKNOWN;
        }
        return detectByFilename(path.getFileName().toString());
    }

    public static boolean isZipContainer(ArchiveFormat format) {
        return format == ArchiveFormat.JAR
                || format == ArchiveFormat.ZIP
                || format == ArchiveFormat.WAR
                || format == ArchiveFormat.EAR
                || format == ArchiveFormat.APK
                || format == ArchiveFormat.AAR;
    }
}
