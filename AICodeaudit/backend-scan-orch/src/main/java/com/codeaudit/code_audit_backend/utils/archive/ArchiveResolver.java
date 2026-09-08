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
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Objects;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import java.util.stream.Stream;

public final class ArchiveResolver {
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
        Files.createDirectories(extractDir);
        extractRar(uploadedPath, extractDir);

        Path resolvedZip = tempRoot.resolve("resolved.zip");
        createZipFromDirectory(extractDir, resolvedZip);
        return new ArchiveReadHandle(uploadedPath, resolvedZip, original, ArchiveFormat.ZIP, tempRoot);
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
        try (Archive archive = new Archive(rarPath.toFile())) {
            FileHeader fileHeader;
            while ((fileHeader = archive.nextFileHeader()) != null) {
                String fileName = fileHeader.getFileName();
                if (fileName == null || fileName.trim().isEmpty()) {
                    continue;
                }
                String normalized = normalizeEntryName(fileName);
                if (normalized.isEmpty()) {
                    continue;
                }
                File outFile = outputDir.resolve(normalized).toFile();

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
                    try (OutputStream os = Files.newOutputStream(outFile.toPath())) {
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
        while (p.startsWith("/")) {
            p = p.substring(1);
        }
        while (p.endsWith("/")) {
            p = p.substring(0, p.length() - 1);
        }
        return p.trim();
    }

    private static class SafeExtractCallback implements IArchiveExtractCallback {
        private final IInArchive archive;
        private final Path outputDir;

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
            final File outFile = outputDir.resolve(normalized).toFile();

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
            return data -> {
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

    private static void createZipFromDirectory(Path baseDir, Path zipPath) throws IOException {
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(zipPath));
             Stream<Path> paths = Files.walk(baseDir)) {
            paths.filter(path -> !path.equals(baseDir) && !Files.isDirectory(path)).forEach(path -> {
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
