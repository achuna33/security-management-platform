package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.audit.ai.evidence.AuditRunContext;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveReadHandle;
import lombok.Getter;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Objects;

public final class ArchiveSourceIdentity {
    public static final String VERSION = "archive-source-identity/1";
    private static final long MAX_BYTES = 256L * 1024 * 1024;
    @Getter private final String artifactRef;
    @Getter private final String artifactSha256;
    @Getter private final String effectiveSha256;
    private final FileState original;
    private final FileState effective;

    private ArchiveSourceIdentity(FileState original, FileState effective) {
        this.original = original;
        this.effective = effective;
        this.artifactRef = original.path.toString();
        this.artifactSha256 = original.sha256;
        this.effectiveSha256 = effective.sha256;
    }

    static ArchiveSourceIdentity capture(ArchiveReadHandle handle, FileState original) throws IOException {
        if (original == null) throw new IOException("ARCHIVE_SOURCE_UNBOUND");
        original.verify();
        FileState effective = original.path.equals(handle.getEffectivePath().toAbsolutePath().normalize())
                ? original : captureFile(handle.getEffectivePath());
        return new ArchiveSourceIdentity(original, effective);
    }

    static FileState captureFile(Path source) throws IOException {
        Path path = source.toAbsolutePath().normalize();
        BasicFileAttributes before = attributes(path);
        if (before.size() > MAX_BYTES) throw new IOException("ARCHIVE_SOURCE_SIZE_LIMIT");
        MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException(exception);
        }
        try (InputStream input = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS)) {
            byte[] buffer = new byte[8192];
            long total = 0;
            int count;
            while ((count = input.read(buffer)) != -1) {
                total += count;
                if (total > MAX_BYTES) throw new IOException("ARCHIVE_SOURCE_SIZE_LIMIT");
                digest.update(buffer, 0, count);
            }
        }
        BasicFileAttributes after = attributes(path);
        if (!same(before, after)) throw new IOException("ARCHIVE_SOURCE_CHANGED");
        StringBuilder hex = new StringBuilder();
        for (byte value : digest.digest()) hex.append(String.format(java.util.Locale.ROOT, "%02x", value & 0xff));
        return new FileState(path, after, hex.toString());
    }

    public void verify() throws IOException {
        original.verify();
        if (effective != original) effective.verify();
    }

    public String fingerprint() {
        return AuditRunContext.digest(Arrays.asList(VERSION, artifactRef, artifactSha256, effectiveSha256));
    }

    private static BasicFileAttributes attributes(Path path) throws IOException {
        BasicFileAttributes attributes = Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!attributes.isRegularFile() || attributes.isSymbolicLink()) throw new IOException("ARCHIVE_SOURCE_UNAVAILABLE");
        return attributes;
    }

    private static boolean same(BasicFileAttributes before, BasicFileAttributes after) {
        return before.size() == after.size() && before.lastModifiedTime().equals(after.lastModifiedTime())
                && Objects.equals(before.fileKey(), after.fileKey());
    }

    static final class FileState {
        private final Path path;
        private final BasicFileAttributes attributes;
        private final String sha256;

        private FileState(Path path, BasicFileAttributes attributes, String sha256) {
            this.path = path;
            this.attributes = attributes;
            this.sha256 = sha256;
        }

        private void verify() throws IOException {
            FileState current = captureFile(path);
            if (!same(attributes, current.attributes) || !sha256.equals(current.sha256))
                throw new IOException("ARCHIVE_SOURCE_CHANGED");
        }
    }
}
