package com.codeaudit.code_audit_backend.scan.inventory;

import com.codeaudit.code_audit_backend.audit.ai.evidence.AuditRunContext;
import com.codeaudit.code_audit_backend.model.AuditEvidenceSnapshot;
import com.codeaudit.code_audit_backend.repository.AuditEvidenceSnapshotRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.Data;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.io.*;
import java.nio.file.*;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.MessageDigest;
import java.util.*;
import java.util.zip.*;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveZips;

@Service
public class EvidenceSnapshotBuilder {
    private static final long MAX_ARTIFACT_BYTES = 256L * 1024 * 1024;
    private static final long MAX_EXPANDED_BYTES = 512L * 1024 * 1024;
    private static final int MAX_FILES = 20000;
    private static final int MAX_FACTS_CHARS = 16 * 1024 * 1024;
    private final AuditEvidenceSnapshotRepository repository;
    private final ObjectMapper mapper;
    private final Path root;

    public EvidenceSnapshotBuilder(AuditEvidenceSnapshotRepository repository, ObjectMapper mapper,
            @Value("${ai.audit.evidence.snapshot-root:./uploads/audit-evidence-snapshots}") String root) {
        this.repository = repository;
        this.mapper = mapper;
        this.root = Paths.get(root).toAbsolutePath().normalize();
    }

    public FrozenArtifact freeze(Long projectId, Path artifact, String expectedSha256) throws IOException {
        if (projectId == null || projectId <= 0 || artifact == null || Files.isSymbolicLink(artifact)) {
            throw new IOException("INVALID_ARTIFACT_BINDING");
        }
        Files.createDirectories(root);
        Path projectRoot = root.toRealPath().resolve(projectId.toString());
        if (Files.isSymbolicLink(projectRoot)) {
            throw new IOException("SNAPSHOT_PATH_SYMLINK");
        }
        Files.createDirectories(projectRoot);
        Path temporary = Files.createTempFile(projectRoot, "freeze-", ".zip");
        try {
            if (Files.isDirectory(artifact, LinkOption.NOFOLLOW_LINKS)) {
                archiveDirectory(artifact, temporary);
            } else if (Files.isRegularFile(artifact, LinkOption.NOFOLLOW_LINKS)) {
                try (InputStream input = Files.newInputStream(artifact);
                     OutputStream output = Files.newOutputStream(temporary)) {
                    copy(input, output, MAX_ARTIFACT_BYTES, null);
                }
            } else {
                throw new IOException("ARTIFACT_NOT_FOUND");
            }
            String digest = hash(temporary);
            if (expectedSha256 != null && !expectedSha256.trim().isEmpty()
                    && !digest.equalsIgnoreCase(expectedSha256.trim())) {
                throw new IOException("ARTIFACT_DIGEST_MISMATCH");
            }
            List<SourceFile> manifest = manifest(temporary);
            Path destination = projectRoot.resolve(digest + ".zip");
            try {
                Files.move(temporary, destination);
            } catch (FileAlreadyExistsException exists) {
                if (Files.isSymbolicLink(destination) || !digest.equals(hash(destination))) {
                    throw new IOException("SNAPSHOT_INTEGRITY_ERROR", exists);
                }
            }
            FrozenArtifact frozen = new FrozenArtifact();
            frozen.setProjectId(projectId);
            frozen.setArtifactPath(destination);
            frozen.setSha256(digest);
            frozen.setManifest(manifest);
            frozen.setWorkerArtifactBound(expectedSha256 != null && !expectedSha256.trim().isEmpty());
            return frozen;
        } finally {
            Files.deleteIfExists(temporary);
        }
    }

    @Transactional(rollbackFor = Exception.class)
    public AuditEvidenceSnapshot publish(FrozenArtifact frozen, Long taskId, Map<String, Object> facts,
            List<EntryRecord> entries, List<String> collectionDebts) throws IOException {
        if (frozen == null || !frozen.getSha256().equals(hash(frozen.getArtifactPath()))) {
            throw new IOException("SNAPSHOT_INTEGRITY_ERROR");
        }
        List<String> debts = new ArrayList<String>(collectionDebts);
        Map<String, Object> boundFacts = new LinkedHashMap<String, Object>();
        if (facts != null) boundFacts.putAll(facts);
        boundFacts.put("_snapshotSourceBinding", Arrays.asList("worker-boundary/2",
                frozen.getSha256(), frozen.isWorkerArtifactBound()));
        String factsJson = mapper.writeValueAsString(boundFacts);
        if (factsJson.length() > MAX_FACTS_CHARS) {
            Map<String, Object> omitted = new LinkedHashMap<String, Object>();
            omitted.put("_snapshotSourceBinding", boundFacts.get("_snapshotSourceBinding"));
            Map<String, Object> omission = new LinkedHashMap<String, Object>();
            omission.put("reason", "WORKER_FACTS_LIMIT");
            omission.put("originalFactsSha256", com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle.sha256(
                    factsJson.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
            omission.put("originalSerializedChars", factsJson.length());
            omitted.put("_omittedFacts", omission);
            Map<String, Integer> counts = new LinkedHashMap<String, Integer>();
            for (String key : Arrays.asList("nodes", "edges", "routes")) {
                if (boundFacts.get(key) instanceof List) counts.put(key, ((List<?>) boundFacts.get(key)).size());
            }
            Object relations = boundFacts.get("businessRelationFacts");
            if (relations instanceof Map) for (String key : Arrays.asList("resources", "operations", "values", "keyBindings", "predicates", "controlBindings", "discoveryDebts")) {
                Object rows = ((Map<?, ?>) relations).get(key);
                if (rows instanceof List) counts.put("business." + key, ((List<?>) rows).size());
            }
            omitted.put("_omittedFactCounts", counts);
            factsJson = mapper.writeValueAsString(omitted);
            debts.add("WORKER_FACTS_LIMIT");
        }
        if (facts != null && !facts.isEmpty() && !frozen.isWorkerArtifactBound()) {
            debts.add("WORKER_ARTIFACT_BINDING_UNKNOWN");
        }
        AuditEvidenceSnapshot snapshot = new AuditEvidenceSnapshot();
        snapshot.setProjectId(frozen.getProjectId());
        snapshot.setScanTaskId(taskId);
        snapshot.setState("BUILDING");
        snapshot.setArtifactRef(frozen.getArtifactPath().toString());
        snapshot.setArtifactSha256(frozen.getSha256());
        snapshot.setManifestJson(mapper.writeValueAsString(frozen.getManifest()));
        snapshot.setFactsJson(factsJson);
        snapshot.setFactsDigest(AuditRunContext.digest(mapper.readValue(factsJson, Object.class)));
        snapshot.setSnapshotKey(AuditRunContext.digest(Arrays.asList(snapshot.getArtifactSha256(),
                snapshot.getFactsDigest(), snapshot.getInventoryVersion(), snapshot.getExtractorVersion(),
                entries, new LinkedHashSet<String>(debts))));
        Optional<AuditEvidenceSnapshot> existingSnapshot = repository.findByProjectIdAndSnapshotKeyAndState(
                frozen.getProjectId(), snapshot.getSnapshotKey(), "READY");
        if (existingSnapshot.isPresent()) {
            return requireReady(frozen.getProjectId(), existingSnapshot.get().getId());
        }
        snapshot.setEntriesJson("[]");
        snapshot.setDebtsJson("[]");
        snapshot.setInventoryCompleteness("PARTIAL");
        snapshot = repository.saveAndFlush(snapshot);
        Map<String, EntryVariant> variants = new LinkedHashMap<String, EntryVariant>();
        for (EntryRecord entry : entries) {
            EntryVariant variant = EntryVariant.from(snapshot.getId(), entry);
            if ("UNRESOLVED_LOCATION".equals(variant.getResolution())) {
                debts.add("UNRESOLVED_LOCATION:" + variant.getEntryKey());
            }
            if (entry.getTransportBinding().containsKey("routeResolution")
                    || entry.getTransportBinding().containsKey("methodScopeResolution")) {
                debts.add("UNRESOLVED_BINDING:" + variant.getEntryKey());
            }
            EntryVariant existing = variants.get(variant.getEntryKey());
            if (existing == null) {
                variants.put(variant.getEntryKey(), variant);
            } else {
                for (String provenance : variant.getProvenance()) {
                    if (!existing.getProvenance().contains(provenance)) {
                        existing.getProvenance().add(provenance);
                    }
                }
            }
        }
        snapshot.setEntriesJson(mapper.writeValueAsString(variants.values()));
        snapshot.setDebtsJson(mapper.writeValueAsString(new LinkedHashSet<String>(debts)));
        snapshot.setInventoryCompleteness(debts.isEmpty() ? "COMPLETE_DECLARED_SCOPE" : "PARTIAL");
        snapshot.setState("READY");
        return repository.saveAndFlush(snapshot);
    }

    @Transactional(readOnly = true)
    public AuditEvidenceSnapshot requireReady(Long projectId, Long snapshotId) throws IOException {
        AuditEvidenceSnapshot snapshot = repository.findByIdAndProjectIdAndState(snapshotId, projectId, "READY")
                .orElseThrow(() -> new IllegalArgumentException("SNAPSHOT_NOT_FOUND"));
        Path path = Paths.get(snapshot.getArtifactRef()).toAbsolutePath().normalize();
        Path projectRoot = root.toRealPath().resolve(projectId.toString());
        if (Files.isSymbolicLink(projectRoot) || Files.isSymbolicLink(path)
                || !path.getParent().equals(projectRoot) || !path.toRealPath().startsWith(projectRoot)
                || !snapshot.getArtifactSha256().equals(hash(path))
                || !snapshot.getFactsDigest().equals(AuditRunContext.digest(mapper.readValue(snapshot.getFactsJson(), Object.class)))) {
            throw new IOException("SNAPSHOT_INTEGRITY_ERROR");
        }
        return snapshot;
    }

    private void archiveDirectory(Path directory, Path output) throws IOException {
        final Path sourceRoot = directory.toRealPath();
        if (output.toAbsolutePath().normalize().startsWith(sourceRoot)) {
            throw new IOException("SNAPSHOT_DESTINATION_INSIDE_SOURCE");
        }
        final List<Path> files = new ArrayList<Path>();
        Files.walkFileTree(sourceRoot, new SimpleFileVisitor<Path>() {
            @Override
            public FileVisitResult visitFile(Path path, BasicFileAttributes attributes) throws IOException {
                if (attributes.isSymbolicLink() || !attributes.isRegularFile() || files.size() >= MAX_FILES
                        || !path.toRealPath().startsWith(sourceRoot)) {
                    throw new IOException("DIRECTORY_UNSAFE_OR_LIMITED");
                }
                files.add(path);
                return FileVisitResult.CONTINUE;
            }
        });
        Collections.sort(files);
        long remaining = MAX_EXPANDED_BYTES;
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(output))) {
            for (Path file : files) {
                BasicFileAttributes before = Files.readAttributes(file, BasicFileAttributes.class,
                        LinkOption.NOFOLLOW_LINKS);
                ZipEntry entry = new ZipEntry(sourceRoot.relativize(file).toString().replace('\\', '/'));
                entry.setTime(0L);
                zip.putNextEntry(entry);
                try (InputStream input = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS)) {
                    remaining -= copy(input, zip, remaining, null);
                }
                zip.closeEntry();
                BasicFileAttributes after = Files.readAttributes(file, BasicFileAttributes.class,
                        LinkOption.NOFOLLOW_LINKS);
                if (after.isSymbolicLink() || before.size() != after.size()
                        || !before.lastModifiedTime().equals(after.lastModifiedTime())) {
                    throw new IOException("DIRECTORY_CHANGED_DURING_FREEZE");
                }
            }
        }
        if (Files.size(output) > MAX_ARTIFACT_BYTES) {
            throw new IOException("ARTIFACT_SIZE_LIMIT");
        }
    }

    private List<SourceFile> manifest(Path archive) throws IOException {
        List<SourceFile> manifest = new ArrayList<SourceFile>();
        Set<String> paths = new HashSet<String>();
        long remaining = MAX_EXPANDED_BYTES;
        try (ZipFile zip = ArchiveZips.open(archive.toFile())) {
            Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                String name = entry.getName();
                if (name.startsWith("/") || name.contains("\\") || name.matches("^[A-Za-z]:.*")
                        || Arrays.asList(name.split("/", -1)).contains("..") || !paths.add(name)) {
                    throw new IOException("UNSAFE_OR_DUPLICATE_ARCHIVE_PATH");
                }
                if (paths.size() > MAX_FILES) {
                    throw new IOException("ARTIFACT_FILE_LIMIT");
                }
                if (entry.isDirectory()) {
                    continue;
                }
                MessageDigest digest = digest();
                long size;
                try (InputStream input = zip.getInputStream(entry)) {
                    size = copy(input, null, remaining, digest);
                }
                remaining -= size;
                SourceFile source = new SourceFile();
                source.setFile(name);
                source.setSize(size);
                source.setSha256(hex(digest.digest()));
                manifest.add(source);
            }
        }
        manifest.sort(Comparator.comparing(SourceFile::getFile));
        return manifest;
    }

    private static long copy(InputStream input, OutputStream output, long maxBytes, MessageDigest digest)
            throws IOException {
        byte[] buffer = new byte[8192];
        long total = 0;
        int count;
        while ((count = input.read(buffer)) != -1) {
            total += count;
            if (total > maxBytes) {
                throw new IOException("ARTIFACT_SIZE_LIMIT");
            }
            if (output != null) {
                output.write(buffer, 0, count);
            }
            if (digest != null) {
                digest.update(buffer, 0, count);
            }
        }
        return total;
    }

    private static String hash(Path file) throws IOException {
        MessageDigest digest = digest();
        try (InputStream input = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS)) {
            copy(input, null, MAX_ARTIFACT_BYTES, digest);
        }
        return hex(digest.digest());
    }

    private static MessageDigest digest() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (java.security.NoSuchAlgorithmException exception) {
            throw new IllegalStateException(exception);
        }
    }

    private static String hex(byte[] bytes) {
        StringBuilder text = new StringBuilder();
        for (byte value : bytes) {
            text.append(String.format(Locale.ROOT, "%02x", value & 0xff));
        }
        return text.toString();
    }

    @Data
    public static class FrozenArtifact {
        private Long projectId;
        private Path artifactPath;
        private String sha256;
        private List<SourceFile> manifest;
        private boolean workerArtifactBound;
    }

    @Data
    public static class SourceFile {
        private String file;
        private long size;
        private String sha256;
    }
}
