package com.codeaudit.code_audit_backend.audit.codeql;

import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveReadHandle;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveResolver;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveTypeUtil;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.Objects;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveZips;

@Slf4j
public abstract class AbstractCodeQlRunner implements CodeQlRunner {

    @Value("${uploadFilePath}")
    protected String uploadFilePath;

    @Value("${codeql.language:java}")
    protected String codeqlLanguage;

    @Value("${codeql.query.suites:java-security-extended.qls}")
    protected String codeqlQuerySuites;

    @Value("${codeql.query.suites.java:}")
    protected String javaQuerySuites;

    @Value("${codeql.query.suites.go:}")
    protected String goQuerySuites;

    @Value("${codeql.query.suites.python:}")
    protected String pythonQuerySuites;

    @Override
    public Path resolveUploadedArchive(ProjectConfigDTO projectConfigDTO) {
        if (projectConfigDTO == null || projectConfigDTO.getFileUuid() == null) {
            throw new IllegalArgumentException("projectConfigDTO/fileUuid is null");
        }
        String fileUuid = projectConfigDTO.getFileUuid();

        List<Path> candidates = new ArrayList<>();

        // 配置的路径
        Path configuredCandidate = Paths.get(uploadFilePath).resolve(fileUuid).normalize();
        candidates.add(configuredCandidate);

        // 当前工作目录下的uploads
        Path userDir = Paths.get(System.getProperty("user.dir", ".")).toAbsolutePath().normalize();
        candidates.add(userDir.resolve("uploads").resolve(fileUuid).normalize());

        // 额外的回退路径
        candidates.add(userDir.resolve("backend").resolve("uploads").resolve(fileUuid).normalize());
        if (userDir.getParent() != null) {
            candidates.add(userDir.getParent().resolve("backend").resolve("uploads").resolve(fileUuid).normalize());
            candidates.add(userDir.getParent().resolve("uploads").resolve(fileUuid).normalize());
        }

        // 打印所有尝试的路径，便于调试
        log.info("Resolving uploaded archive for fileUuid={}", fileUuid);
        for (Path candidate : candidates) {
            log.info("Trying candidate path: {}", candidate);
            if (Files.exists(candidate)) {
                log.info("Found uploaded archive at: {}", candidate);
                return candidate;
            }
        }
        throw new IllegalArgumentException("Uploaded archive not found by all candidates, fileUuid=" + fileUuid
                + ", configuredBase=" + uploadFilePath);
    }

    @Override
    public void extractUploadedArchive(Path uploadedArchivePath, Path srcDir) throws IOException {
        Objects.requireNonNull(uploadedArchivePath, "uploadedArchivePath");
        Objects.requireNonNull(srcDir, "srcDir");
        if (!Files.exists(uploadedArchivePath)) {
            throw new IllegalArgumentException("Uploaded archive not found: " + uploadedArchivePath);
        }

        try (ArchiveReadHandle handle = ArchiveResolver.resolveForRead(uploadedArchivePath);
                ZipFile zipFile = zipFileFromEffective(handle)) {

            Enumeration<? extends ZipEntry> entries = zipFile.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                if (entry.isDirectory()) {
                    continue;
                }

                String name = entry.getName().replace('\\', '/');
                if (name.contains("..")) {
                    continue;
                }

                Path target = srcDir.resolve(name).normalize();
                if (!target.startsWith(srcDir.normalize())) {
                    continue;
                }

                Files.createDirectories(target.getParent());
                try (InputStream is = zipFile.getInputStream(entry)) {
                    Files.copy(is, target, StandardCopyOption.REPLACE_EXISTING);
                }
            }
        } catch (Exception e) {
            throw new IOException(
                    "Failed to extract uploaded archive: " + uploadedArchivePath + ", err=" + e.getMessage(), e);
        }
    }

    protected String resolveAnalyzeSuites() {
        return resolveAnalyzeSuites(codeqlLanguage);
    }

    protected String resolveAnalyzeSuites(String language) {
        String normalizedLanguage = normalizeCodeqlLanguage(language);
        String perLanguageSuites;
        if ("go".equals(normalizedLanguage)) {
            perLanguageSuites = goQuerySuites;
        } else if ("python".equals(normalizedLanguage)) {
            perLanguageSuites = pythonQuerySuites;
        } else {
            perLanguageSuites = javaQuerySuites;
        }
        if (perLanguageSuites != null && !perLanguageSuites.trim().isEmpty()) {
            return normalizeSuites(perLanguageSuites, normalizedLanguage);
        }
        if (codeqlQuerySuites == null || codeqlQuerySuites.trim().isEmpty()) {
            return normalizedLanguage + "-security-extended.qls";
        }
        String globalSuites = codeqlQuerySuites.trim();
        // 全局出厂值是 java 套件：非 java 语言按语言族缺省套件替换（go/python 同款特判）
        if ("java-security-extended.qls".equals(globalSuites)) {
            if ("go".equals(normalizedLanguage)) {
                return "go-security-extended.qls";
            }
            if ("python".equals(normalizedLanguage)) {
                return "python-security-extended.qls";
            }
        }
        return normalizeSuites(globalSuites, normalizedLanguage);
    }

    protected String normalizeCodeqlLanguage(String language) {
        if (language == null || language.trim().isEmpty()) {
            return codeqlLanguage != null && !codeqlLanguage.trim().isEmpty()
                    ? codeqlLanguage.trim().toLowerCase()
                    : "java";
        }
        String value = language.trim().toLowerCase();
        if ("golang".equals(value)) {
            return "go";
        }
        return value;
    }

    private String normalizeSuites(String suites, String normalizedLanguage) {
        if (suites == null || suites.trim().isEmpty()) {
            return normalizedLanguage + "-security-extended.qls";
        }
        String[] parts = suites.split(",");
        StringBuilder sb = new StringBuilder();
        for (String part : parts) {
            String item = part == null ? "" : part.trim();
            if (item.isEmpty()) {
                continue;
            }
            if (sb.length() > 0) {
                sb.append(" ");
            }
            sb.append(item);
        }
        if (sb.length() == 0) {
            return normalizedLanguage + "-security-extended.qls";
        }
        return sb.toString();
    }

    private ZipFile zipFileFromEffective(ArchiveReadHandle handle) throws IOException {
        if (!ArchiveTypeUtil.isZipContainer(handle.getEffectiveFormat())) {
            throw new IllegalArgumentException(
                    "Unsupported archive format for CodeQL scan: " + handle.getEffectiveFormat());
        }
        return ArchiveZips.open(handle.getEffectivePath().toFile());
    }
}
