package com.codeaudit.code_audit_backend.utils.archive;

import com.github.junrar.Archive;
import com.github.junrar.exception.UnsupportedRarV5Exception;
import com.github.junrar.rarfile.FileHeader;
import net.sf.sevenzipjbinding.ExtractAskMode;
import net.sf.sevenzipjbinding.ExtractOperationResult;
import net.sf.sevenzipjbinding.IArchiveExtractCallback;
import net.sf.sevenzipjbinding.IInArchive;
import net.sf.sevenzipjbinding.ISequentialOutStream;
import net.sf.sevenzipjbinding.PropID;
import net.sf.sevenzipjbinding.SevenZip;
import net.sf.sevenzipjbinding.SevenZipException;
import net.sf.sevenzipjbinding.impl.RandomAccessFileInStream;

import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicLong;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import java.util.stream.Stream;

public final class ArchiveResolver {
    private static final long MAX_RAR_ENTRY_BYTES = 32L * 1024L * 1024L;
    private static final long MAX_RAR_TOTAL_BYTES = 256L * 1024L * 1024L;
    private static final int MAX_RAR_ENTRIES = 10000;

    private ArchiveResolver() {
    }

    public static ArchiveReadHandle resolveForRead(Path uploadedPath) throws IOException {
        Objects.requireNonNull(uploadedPath, "uploadedPath");
        ArchiveFormat original = ArchiveTypeUtil.detectByPath(uploadedPath);
        if (original != ArchiveFormat.RAR) {
            return new ArchiveReadHandle(uploadedPath, uploadedPath, original, original, null);
        }

        Path tempRoot = Files.createTempDirectory("archive-resolve-");
        Path extractDir = tempRoot.resolve("extract");
        try {
            Files.createDirectories(extractDir);
            extractRar(uploadedPath, extractDir);

            Path resolvedZip = tempRoot.resolve("resolved.zip");
            createZipFromDirectory(extractDir, resolvedZip);
            return new ArchiveReadHandle(uploadedPath, resolvedZip, original, ArchiveFormat.ZIP, tempRoot);
        } catch (IOException | RuntimeException failure) {
            try {
                new ArchiveReadHandle(uploadedPath, tempRoot, original, ArchiveFormat.RAR, tempRoot).close();
            } catch (IOException ignored) {
                // Preserve the extraction failure; cleanup is best effort.
            }
            throw failure;
        }
    }

    private static void extractRar(Path rarPath, Path outputDir) throws IOException {
        IOException sevenZipError = null;
        try {
            // Prefer SevenZipJBinding first for better filename encoding compatibility.
            extractRarWithSevenZip(rarPath, outputDir);
            return;
        } catch (Exception e) {
            sevenZipError = toIoException("RAR extraction failed by SevenZipJBinding", e);
        }

        // SevenZip can materialize a prefix before reporting an error.  Start
        // the fallback extractor with a clean directory so stale/partial
        // files cannot be exposed in the synthesized archive.
        clearDirectoryContents(outputDir);
        try {
            extractRarWithJunrar(rarPath, outputDir);
        } catch (Exception e) {
            IOException junrarError = toIoException("RAR extraction failed by junrar", e);
            if (sevenZipError != null) {
                throw new IOException(junrarError.getMessage() + "; fallback detail: " + sevenZipError.getMessage(), junrarError);
            }
            throw junrarError;
        }
    }

    private static void extractRarWithJunrar(Path rarPath, Path outputDir) throws Exception {
        final AtomicLong totalBytes = new AtomicLong(0L);
        int entryCount = 0;
        try (Archive archive = new Archive(rarPath.toFile())) {
            FileHeader fileHeader;
            while ((fileHeader = archive.nextFileHeader()) != null) {
                if (++entryCount > MAX_RAR_ENTRIES) {
                    throw new IOException("RAR contains too many entries");
                }
                String fileName = fileHeader.getFileName();
                if (fileName == null || fileName.trim().isEmpty()) {
                    continue;
                }
                String normalized = normalizeEntryName(fileName);
                if (normalized.isEmpty()) {
                    continue;
                }
                File outFile = safeOutputPath(outputDir, normalized).toFile();

                String canonicalTarget = outputDir.toFile().getCanonicalPath();
                String canonicalOut = outFile.getCanonicalPath();
                if (!canonicalOut.startsWith(canonicalTarget + File.separator) && !canonicalOut.equals(canonicalTarget)) {
                    throw new IOException("RAR entry path traversal blocked: " + normalized);
                }

                if (fileHeader.isDirectory()) {
                    if (!outFile.exists() && !outFile.mkdirs()) {
                        throw new IOException("Failed to create directory: " + outFile.getAbsolutePath());
                    }
                } else {
                    File parent = outFile.getParentFile();
                    if (parent != null && !parent.exists() && !parent.mkdirs()) {
                        throw new IOException("Failed to create parent directory: " + parent.getAbsolutePath());
                    }
                    try (OutputStream os = new BoundedOutputStream(
                            Files.newOutputStream(outFile.toPath()), totalBytes, MAX_RAR_ENTRY_BYTES,
                            MAX_RAR_TOTAL_BYTES)) {
                        archive.extractFile(fileHeader, os);
                    }
                }
            }
        }
    }

    private static void extractRarWithSevenZip(Path rarPath, Path outputDir) throws IOException {
        try (RandomAccessFile raf = new RandomAccessFile(rarPath.toFile(), "r");
             IInArchive archive = SevenZip.openInArchive(null, new RandomAccessFileInStream(raf))) {
            archive.extract(null, false, new SafeExtractCallback(archive, outputDir));
        } catch (Exception e) {
            throw new IOException("RAR extraction failed: unsupported by junrar and SevenZipJBinding extraction failed: " + e.getMessage(), e);
        }
    }

    private static boolean isLikelyUnsupportedByJunrar(Exception e) {
        Throwable cur = e;
        while (cur != null) {
            if (cur instanceof UnsupportedRarV5Exception) {
                return true;
            }
            String name = cur.getClass().getName();
            if (name != null && name.contains("UnsupportedRar")) {
                return true;
            }
            cur = cur.getCause();
        }
        return false;
    }

    private static IOException toIoException(String message, Exception e) {
        if (e instanceof IOException) {
            return (IOException) e;
        }
        return new IOException(message + ": " + e.getMessage(), e);
    }

    private static String normalizeEntryName(String rawPath) {
        if (rawPath == null) {
            return "";
        }
        String p = rawPath.replace('\\', '/');
        p = p.replaceAll("[\\u0000-\\u001F\\u007F]+", "");
        p = p.replaceAll("/+", "/");
        if (p.startsWith("/") || p.startsWith("//")) {
            return "";
        }
        while (p.startsWith("/")) {
            p = p.substring(1);
        }
        while (p.endsWith("/")) {
            p = p.substring(0, p.length() - 1);
        }
        p = p.trim();
        if (p.isEmpty() || p.startsWith("/") || p.startsWith("../") || p.equals("..")
                || p.contains("/../") || p.endsWith("/..")) {
            return "";
        }
        // Reject Windows drive/UNC forms even when extraction runs on Linux;
        // otherwise the same artifact can become an absolute path on another
        // deployment platform.
        if (p.matches("^[A-Za-z]:($|/.*)") || p.startsWith("//")) {
            return "";
        }
        for (String segment : p.split("/")) {
            if ("..".equals(segment)) {
                return "";
            }
        }
        return p;
    }

    private static Path safeOutputPath(Path outputDir, String normalized) throws IOException {
        if (outputDir == null || normalized == null || normalized.isEmpty()) {
            throw new IOException("Invalid archive entry path");
        }
        Path root = outputDir.toAbsolutePath().normalize();
        Path candidate = root.resolve(normalized).normalize();
        if (!candidate.startsWith(root) || candidate.equals(root)) {
            throw new IOException("Archive entry path traversal blocked: " + normalized);
        }
        Path current = root;
        for (Path part : root.relativize(candidate)) {
            current = current.resolve(part);
            if (Files.isSymbolicLink(current)) {
                throw new IOException("Archive entry traverses a symbolic link: " + normalized);
            }
        }
        return candidate;
    }

    private static void clearDirectoryContents(Path directory) throws IOException {
        if (directory == null || Files.notExists(directory, LinkOption.NOFOLLOW_LINKS)) {
            return;
        }
        try (Stream<Path> children = Files.list(directory)) {
            children.forEach(path -> {
                try {
                    deleteRecursively(path);
                } catch (IOException e) {
                    throw new ArchiveCleanupException(e);
                }
            });
        } catch (ArchiveCleanupException e) {
            throw e.ioException;
        }
    }

    private static void deleteRecursively(Path path) throws IOException {
        if (Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS)
                && !Files.isSymbolicLink(path)) {
            try (Stream<Path> children = Files.list(path)) {
                children.forEach(child -> {
                    try {
                        deleteRecursively(child);
                    } catch (IOException e) {
                        throw new ArchiveCleanupException(e);
                    }
                });
            } catch (ArchiveCleanupException e) {
                throw e.ioException;
            }
        }
        Files.deleteIfExists(path);
    }

    private static final class ArchiveCleanupException extends RuntimeException {
        private final IOException ioException;

        private ArchiveCleanupException(IOException ioException) {
            this.ioException = ioException;
        }
    }

    private static class SafeExtractCallback implements IArchiveExtractCallback {
        private final IInArchive archive;
        private final Path outputDir;
        private final AtomicLong totalBytes = new AtomicLong(0L);
        private int entryCount;

        SafeExtractCallback(IInArchive archive, Path outputDir) {
            this.archive = archive;
            this.outputDir = outputDir;
        }

        @Override
        public ISequentialOutStream getStream(final int index, ExtractAskMode extractAskMode) throws SevenZipException {
            if (extractAskMode != ExtractAskMode.EXTRACT) {
                return null;
            }

            String path = null;
            try {
                // Prefer string-specific API to avoid odd suffix artifacts from generic toString conversion.
                path = archive.getStringProperty(index, PropID.PATH);
            } catch (Exception ignored) {
            }
            if (path == null || path.trim().isEmpty()) {
                Object pathObj = archive.getProperty(index, PropID.PATH);
                if (pathObj instanceof String) {
                    path = (String) pathObj;
                } else if (pathObj instanceof char[]) {
                    path = new String((char[]) pathObj);
                } else if (pathObj != null) {
                    path = pathObj.toString();
                }
            }
            if (path == null || path.trim().isEmpty() || "null".equalsIgnoreCase(path)) {
                path = "entry-" + index;
            }
            final String normalized = normalizeEntryName(path);
            if (normalized.isEmpty()) {
                return null;
            }
            final boolean isFolder = Boolean.TRUE.equals(archive.getProperty(index, PropID.IS_FOLDER));
            final File outFile;
            try {
                outFile = safeOutputPath(outputDir, normalized).toFile();
            } catch (IOException e) {
                throw new SevenZipException(e);
            }

            if (++entryCount > MAX_RAR_ENTRIES) {
                throw new SevenZipException("RAR contains too many entries");
            }

            try {
                String canonicalTarget = outputDir.toFile().getCanonicalPath();
                String canonicalOut = outFile.getCanonicalPath();
                if (!canonicalOut.startsWith(canonicalTarget + File.separator) && !canonicalOut.equals(canonicalTarget)) {
                    throw new IOException("RAR entry path traversal blocked: " + normalized);
                }

                if (isFolder) {
                    if (!outFile.exists() && !outFile.mkdirs()) {
                        throw new IOException("Failed to create directory: " + outFile.getAbsolutePath());
                    }
                    return null;
                }

                File parent = outFile.getParentFile();
                if (parent != null && !parent.exists() && !parent.mkdirs()) {
                    throw new IOException("Failed to create parent directory: " + parent.getAbsolutePath());
                }
            } catch (IOException e) {
                throw new SevenZipException(e);
            }

            final boolean[] firstWrite = {true};
            final long[] entryBytes = {0L};
            return data -> {
                if (data == null) {
                    return 0;
                }
                if (entryBytes[0] > MAX_RAR_ENTRY_BYTES - data.length
                        || totalBytes.get() > MAX_RAR_TOTAL_BYTES - data.length) {
                    throw new SevenZipException("RAR extracted data exceeds configured limit");
                }
                entryBytes[0] += data.length;
                totalBytes.addAndGet(data.length);
                try (OutputStream os = firstWrite[0]
                        ? Files.newOutputStream(outFile.toPath(), StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.WRITE)
                        : Files.newOutputStream(outFile.toPath(), StandardOpenOption.CREATE, StandardOpenOption.APPEND, StandardOpenOption.WRITE)) {
                    firstWrite[0] = false;
                    os.write(data);
                    return data.length;
                } catch (IOException e) {
                    throw new SevenZipException(e);
                }
            };
        }

        @Override
        public void prepareOperation(ExtractAskMode extractAskMode) {
        }

        @Override
        public void setOperationResult(ExtractOperationResult extractOperationResult) throws SevenZipException {
            if (extractOperationResult != ExtractOperationResult.OK) {
                throw new SevenZipException("Extraction failed: " + extractOperationResult);
            }
        }

        @Override
        public void setTotal(long total) {
        }

        @Override
        public void setCompleted(long completeValue) {
        }
    }

    /** Output limiter used by junrar, which otherwise streams decompressed bytes without a cap. */
    private static final class BoundedOutputStream extends OutputStream {
        private final OutputStream delegate;
        private final AtomicLong totalBytes;
        private final long maxEntryBytes;
        private final long maxTotalBytes;
        private long entryBytes;

        private BoundedOutputStream(OutputStream delegate, AtomicLong totalBytes,
                                    long maxEntryBytes, long maxTotalBytes) {
            this.delegate = delegate;
            this.totalBytes = totalBytes;
            this.maxEntryBytes = maxEntryBytes;
            this.maxTotalBytes = maxTotalBytes;
        }

        @Override
        public void write(int b) throws IOException {
            ensureAllowed(1L);
            delegate.write(b);
        }

        @Override
        public void write(byte[] b, int off, int len) throws IOException {
            if (b == null) {
                throw new NullPointerException("b");
            }
            if (off < 0 || len < 0 || off > b.length - len) {
                throw new IndexOutOfBoundsException();
            }
            ensureAllowed(len);
            delegate.write(b, off, len);
        }

        private void ensureAllowed(long amount) throws IOException {
            if (amount > maxEntryBytes - entryBytes
                    || amount > maxTotalBytes - totalBytes.get()) {
                throw new IOException("RAR extracted data exceeds configured limit");
            }
            entryBytes += amount;
            totalBytes.addAndGet(amount);
        }

        @Override
        public void flush() throws IOException {
            delegate.flush();
        }

        @Override
        public void close() throws IOException {
            delegate.close();
        }
    }

    private static void createZipFromDirectory(Path baseDir, Path zipPath) throws IOException {
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(zipPath));
             Stream<Path> paths = Files.walk(baseDir)) {
            paths.filter(path -> !path.equals(baseDir)
                    && Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)).forEach(path -> {
                try {
                    String entryName = baseDir.relativize(path).toString().replace(File.separatorChar, '/');
                    ZipEntry entry = new ZipEntry(entryName);
                    zos.putNextEntry(entry);
                    Files.copy(path, zos);
                    zos.closeEntry();
                } catch (Exception e) {
                    throw new RuntimeException(e);
                }
            });
        } catch (RuntimeException e) {
            if (e.getCause() instanceof IOException) {
                throw (IOException) e.getCause();
            }
            throw e;
        }
    }
}
