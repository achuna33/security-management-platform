package com.codeaudit.code_audit_backend.audit.ai.skill;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.utils.SkillPackagePaths;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * 技能包（ZIP）导入服务：解包校验 → 安装到 config/skills/&lt;skillId&gt;/ → 溯源元数据落盘。
 * <p>
 * ZIP 布局：根（或唯一一级子目录）下必须含 {@code skill.yml}；可选 {@code scripts/} 等随包文件。
 * 防护：zip-slip 条目校验、包大小/条目数上限、清单强校验（复用 {@link SkillManifestParser}）、
 * 脚本 entry 存在性校验、id 与内置/已导入冲突检查（force 覆盖同 id 导入包）。
 */
@Service
@Slf4j
public class SkillPackageService {

    /** 技能包根目录；缺省 config/skills（可配置到任意可写目录） */
    @Value("${ai.skill.package-dir:}")
    private String packageDir;

    /** 数据域注册中心（chatContext key 导入校验；可选装配，缺席时跳过校验——测试构造兼容）。 */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private com.codeaudit.code_audit_backend.audit.ai.skill.chatctx.ProjectContextProviderRegistry chatContextRegistry;

    private static final long MAX_ZIP_BYTES = 20L * 1024 * 1024;
    private static final int MAX_ENTRIES = 300;
    private static final long MAX_ENTRY_BYTES = 8L * 1024 * 1024;

    /** 导入技能溯源元数据。 */
    @lombok.Data
    public static class ImportMeta {
        /** 审核状态常量：导入即待审核；人工确认放行后 CONFIRMED。 */
        public static final String REVIEW_PENDING = "PENDING";
        public static final String REVIEW_CONFIRMED = "CONFIRMED";

        private String skillId;
        private String version;
        private String author;
        private String importedAt;
        private String zipSha256;
        private int fileCount;
        private String originalFilename;
        /** 审核状态：PENDING/CONFIRMED；缺失视为 PENDING（历史导入包同样走人工闸） */
        private String reviewStatus;
        private String reviewedBy;
        private String reviewedAt;
    }

    /**
     * 导入 ZIP 技能包。
     *
     * @param file  上传的 ZIP
     * @param force 同 id 已存在导入包时是否覆盖
     * @return 导入结果（manifest + 溯源）
     */
    public SkillManifest importZip(MultipartFile file, boolean force) throws IOException {
        if (file == null || file.isEmpty()) {
            throw new IllegalArgumentException("ZIP 文件为空");
        }
        if (file.getSize() > MAX_ZIP_BYTES) {
            throw new IllegalArgumentException("ZIP 超过大小上限 " + (MAX_ZIP_BYTES / 1024 / 1024) + "MB");
        }
        byte[] zipBytes = readAllCapped(file.getInputStream(), MAX_ZIP_BYTES);
        Path staging = Files.createTempDirectory("skill-import-");
        try {
            String rootDir = unzip(staging, zipBytes);
            Path manifestPath = locateManifestOrConvert(staging, rootDir);
            String manifestText = new String(Files.readAllBytes(manifestPath), StandardCharsets.UTF_8);
            SkillManifest manifest = SkillManifestParser.parse(manifestText,
                    file.getOriginalFilename() + "#skill.yml");
            validateScriptsExist(manifest, manifestPath.getParent());
            validateChatContextKeys(manifest);

            Path root = SkillPackagePaths.resolveRoot(packageDir);
            Path targetDir = SkillPackagePaths.skillDirIn(root, manifest.getId());
            ImportMeta previousMeta = null;
            boolean keepConfirmed = false;
            if (Files.exists(targetDir)) {
                if (!force) {
                    throw new IllegalArgumentException("技能 ID 已存在: " + manifest.getId()
                            + "（如需覆盖请使用 force）");
                }
                // 内容未变的覆盖导入保留既有确认；内容变了旧确认作废，重新待审核
                previousMeta = readMeta(manifest.getId());
                keepConfirmed = previousMeta != null
                        && ImportMeta.REVIEW_CONFIRMED.equals(previousMeta.getReviewStatus())
                        && previousMeta.getZipSha256() != null
                        && previousMeta.getZipSha256().equals(sha256(zipBytes));
                deleteRecursively(targetDir);
            }
            Files.createDirectories(root);
            copyDirectory(manifestPath.getParent(), targetDir);

            ImportMeta meta = new ImportMeta();
            meta.setSkillId(manifest.getId());
            meta.setVersion(manifest.getVersion());
            meta.setAuthor(manifest.getAuthor());
            meta.setImportedAt(java.time.OffsetDateTime.now().toString());
            meta.setZipSha256(sha256(zipBytes));
            meta.setFileCount(countFiles(targetDir));
            meta.setOriginalFilename(file.getOriginalFilename());
            if (keepConfirmed) {
                meta.setReviewStatus(ImportMeta.REVIEW_CONFIRMED);
                meta.setReviewedBy(previousMeta.getReviewedBy());
                meta.setReviewedAt(previousMeta.getReviewedAt());
            } else {
                meta.setReviewStatus(ImportMeta.REVIEW_PENDING);
            }
            Files.write(SkillPackagePaths.skillDirIn(root, manifest.getId()).resolve(SkillPackagePaths.META_FILE_NAME),
                    JSON.toJSONString(meta).getBytes(StandardCharsets.UTF_8));
            log.info("技能包导入成功 id={} version={} files={} sha256={} review={}",
                    manifest.getId(), manifest.getVersion(), meta.getFileCount(), meta.getZipSha256(),
                    meta.getReviewStatus());
            return manifest;
        } finally {
            deleteRecursively(staging);
        }
    }

    /** 卸载导入技能包；返回 false 表示该技能非导入包（内置技能不可卸载）。 */
    public boolean uninstall(String skillId) throws IOException {
        String safeSkillId = SkillPackagePaths.requireSafeSkillId(skillId);
        Path dir = SkillPackagePaths.skillDirIn(SkillPackagePaths.resolveRoot(packageDir), safeSkillId);
        if (Files.isSymbolicLink(dir)) {
            throw new IllegalArgumentException("技能包目录不能是符号链接");
        }
        if (!Files.isDirectory(dir)) {
            return false;
        }
        deleteRecursively(dir);
        log.info("技能包已卸载 id={}", safeSkillId);
        return true;
    }

    /** 加载全部导入技能清单（目录损坏的包跳过并告警，不阻断整体加载）。 */
    public List<SkillManifest> loadImported() {
        List<SkillManifest> imported = new ArrayList<>();
        Path root = SkillPackagePaths.resolveRoot(packageDir);
        if (!Files.isDirectory(root)) {
            return imported;
        }
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(root)) {
            for (Path dir : stream) {
                if (Files.isSymbolicLink(dir) || !Files.isDirectory(dir)) {
                    continue;
                }
                Path manifestPath = dir.resolve(SkillPackagePaths.MANIFEST_FILE_NAME);
                if (!Files.isRegularFile(manifestPath)) {
                    continue;
                }
                try {
                    String text = new String(Files.readAllBytes(manifestPath), StandardCharsets.UTF_8);
                    imported.add(SkillManifestParser.parse(text, dir.getFileName() + "#skill.yml"));
                } catch (Exception e) {
                    log.warn("导入技能包清单解析失败，已跳过 dir={}: {}", dir, e.getMessage());
                }
            }
        } catch (IOException e) {
            log.warn("导入技能目录读取失败: {}", e.getMessage());
        }
        imported.sort(Comparator.comparingInt(SkillManifest::getOrder)
                .thenComparing(SkillManifest::getId));
        return imported;
    }

    /** 读取导入溯源元数据；不存在返回 null。 */
    public ImportMeta readMeta(String skillId) {
        try {
            Path metaPath = SkillPackagePaths.skillDirIn(SkillPackagePaths.resolveRoot(packageDir), skillId)
                    .resolve(SkillPackagePaths.META_FILE_NAME);
            if (!Files.isRegularFile(metaPath)) {
                return null;
            }
            String text = new String(Files.readAllBytes(metaPath), StandardCharsets.UTF_8);
            return JSONObject.parseObject(text).toJavaObject(ImportMeta.class);
        } catch (Exception e) {
            return null;
        }
    }

    /** 待人工确认放行的导入技能 ID 集合（元数据缺失/损坏的历史包同样视为待审核）。 */
    public java.util.Set<String> loadPendingReviewIds() {
        java.util.Set<String> pending = new java.util.HashSet<>();
        Path root = SkillPackagePaths.resolveRoot(packageDir);
        if (!Files.isDirectory(root)) {
            return pending;
        }
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(root)) {
            for (Path dir : stream) {
                if (Files.isSymbolicLink(dir) || !Files.isDirectory(dir)) {
                    continue;
                }
                ImportMeta meta = readMeta(dir.getFileName().toString());
                if (meta == null || !ImportMeta.REVIEW_CONFIRMED.equals(meta.getReviewStatus())) {
                    pending.add(dir.getFileName().toString());
                }
            }
        } catch (IOException e) {
            log.warn("待审核技能目录读取失败: {}", e.getMessage());
        }
        return pending;
    }

    /**
     * 人工确认放行：置 CONFIRMED 并记录审核人与时间；随后调用方应 reload 注册表。
     * 仅导入技能可确认（内置技能随平台发布即受信）。
     */
    public ImportMeta markReviewed(String skillId, String reviewer) throws IOException {
        String safeSkillId = SkillPackagePaths.requireSafeSkillId(skillId);
        ImportMeta meta = readMeta(safeSkillId);
        if (meta == null) {
            throw new IllegalArgumentException("仅导入技能可确认（未找到导入元数据）: " + safeSkillId);
        }
        meta.setReviewStatus(ImportMeta.REVIEW_CONFIRMED);
        meta.setReviewedBy(reviewer != null && !reviewer.trim().isEmpty() ? reviewer.trim() : "unknown");
        meta.setReviewedAt(java.time.OffsetDateTime.now().toString());
        Files.write(SkillPackagePaths.skillDirIn(SkillPackagePaths.resolveRoot(packageDir), safeSkillId)
                        .resolve(SkillPackagePaths.META_FILE_NAME),
                JSON.toJSONString(meta).getBytes(StandardCharsets.UTF_8));
        log.info("技能包人工确认放行 id={} reviewer={}", safeSkillId, meta.getReviewedBy());
        return meta;
    }

    private String unzip(Path targetDir, byte[] zipBytes) throws IOException {
        int entries = 0;
        String singleRoot = null;
        boolean rootHasFiles = false;
        try (ZipInputStream zip = new ZipInputStream(new java.io.ByteArrayInputStream(zipBytes))) {
            ZipEntry entry;
            while ((entry = zip.getNextEntry()) != null) {
                if (++entries > MAX_ENTRIES) {
                    throw new IllegalArgumentException("ZIP 条目数超过上限 " + MAX_ENTRIES);
                }
                if (entry.isDirectory()) {
                    continue;
                }
                String name = entry.getName();
                Path resolved = targetDir.resolve(name).normalize();
                if (!resolved.startsWith(targetDir)) {
                    throw new IllegalArgumentException("ZIP 条目路径越界（zip-slip）: " + name);
                }
                if (entry.getSize() > MAX_ENTRY_BYTES) {
                    throw new IllegalArgumentException("ZIP 单文件超过大小上限: " + name);
                }
                Files.createDirectories(resolved.getParent());
                {
                    java.io.ByteArrayOutputStream buffer = new java.io.ByteArrayOutputStream();
                    byte[] chunk = new byte[8192];
                    int read;
                    long total = 0;
                    while ((read = zip.read(chunk)) != -1) {
                        total += read;
                        if (total > MAX_ENTRY_BYTES) {
                            throw new IllegalArgumentException("ZIP 单文件超过大小上限: " + name);
                        }
                        buffer.write(chunk, 0, read);
                    }
                    Files.write(resolved, buffer.toByteArray());
                }
                // 统计根结构：无 skill.yml 时支持唯一一级目录包一层
                String relative = targetDir.toAbsolutePath().normalize()
                        .relativize(resolved.toAbsolutePath().normalize()).toString().replace('\\', '/');
                if (!relative.contains("/")) {
                    rootHasFiles = true;
                } else {
                    String top = relative.substring(0, relative.indexOf('/'));
                    if (singleRoot == null) {
                        singleRoot = top;
                    } else if (!singleRoot.equals(top)) {
                        singleRoot = "";
                    }
                }
            }
        }
        if (rootHasFiles && singleRoot != null && !singleRoot.isEmpty()) {
            singleRoot = "";
        }
        return singleRoot == null ? "" : singleRoot;
    }

    /** 定位 skill.yml：优先 zip 根，其次唯一一级子目录。 */
    private Path locateManifest(Path staging, String singleRoot) {
        Path rootManifest = staging.resolve(SkillPackagePaths.MANIFEST_FILE_NAME);
        if (Files.isRegularFile(rootManifest)) {
            return rootManifest;
        }
        if (singleRoot != null && !singleRoot.isEmpty()) {
            Path nested = staging.resolve(singleRoot).resolve(SkillPackagePaths.MANIFEST_FILE_NAME);
            if (Files.isRegularFile(nested)) {
                return nested;
            }
        }
        return null;
    }

    /**
     * 定位 skill.yml；缺失时兜底：若包内存在 Claude/DeepSeek harness 格式的 SKILL.md
     * （frontmatter + 正文），解析 frontmatter 并以正文为 promptSection 自动生成 skill.yml
     * （写在 SKILL.md 同目录，随包一并安装）。两种清单都缺失才报错。
     */
    private Path locateManifestOrConvert(Path staging, String singleRoot) throws IOException {
        Path manifestPath = locateManifest(staging, singleRoot);
        if (manifestPath != null) {
            return manifestPath;
        }
        Path skillMd = locateSkillMd(staging, singleRoot);
        if (skillMd == null) {
            throw new IllegalArgumentException(
                    "ZIP 中未找到 skill.yml（应位于压缩包根或唯一一级子目录；"
                            + "也无 SKILL.md 可自动转换）");
        }
        log.info("未找到 skill.yml，检测到 SKILL.md，自动转换: {}", skillMd);
        String converted = convertSkillMd(new String(Files.readAllBytes(skillMd), StandardCharsets.UTF_8));
        Path generated = skillMd.getParent().resolve(SkillPackagePaths.MANIFEST_FILE_NAME);
        Files.write(generated, converted.getBytes(StandardCharsets.UTF_8));
        return generated;
    }

    /** 定位 SKILL.md：优先 zip 根，其次唯一一级子目录；不存在返回 null。 */
    private Path locateSkillMd(Path staging, String singleRoot) {
        Path rootSkillMd = staging.resolve(SkillPackagePaths.SKILL_MD_FILE_NAME);
        if (Files.isRegularFile(rootSkillMd)) {
            return rootSkillMd;
        }
        if (singleRoot != null && !singleRoot.isEmpty()) {
            Path nested = staging.resolve(singleRoot).resolve(SkillPackagePaths.SKILL_MD_FILE_NAME);
            if (Files.isRegularFile(nested)) {
                return nested;
            }
        }
        return null;
    }

    /**
     * SKILL.md → skill.yml 转换：解析 frontmatter（name/description 等），
     * 正文整体作为 promptSection（PROMPT 级技能）。生成的清单仍走
     * {@link SkillManifestParser#parse} 强校验，非法 id/空 frontmatter 在解析阶段拦截。
     */
    private String convertSkillMd(String skillMdText) {
        String text = skillMdText.replace("\r\n", "\n");
        if (!text.startsWith("---\n")) {
            throw new IllegalArgumentException("SKILL.md 缺少 YAML frontmatter（应以 --- 开头）");
        }
        int end = text.indexOf("\n---", 4);
        if (end < 0) {
            throw new IllegalArgumentException("SKILL.md frontmatter 未闭合（缺少结束 ---）");
        }
        String frontMatter = text.substring(4, end);
        String body = text.substring(Math.min(text.length(), end + 4)).replaceFirst("^\\s+", "");
        Object parsed;
        try {
            parsed = new org.yaml.snakeyaml.Yaml().load(frontMatter);
        } catch (org.yaml.snakeyaml.error.YAMLException e) {
            throw new IllegalArgumentException("SKILL.md frontmatter YAML 语法错误: " + e.getMessage(), e);
        }
        if (!(parsed instanceof Map)) {
            throw new IllegalArgumentException("SKILL.md frontmatter 必须是键值映射");
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> fm = (Map<String, Object>) parsed;
        Object name = fm.get("name");
        Object description = fm.get("description");
        if (name == null || name.toString().trim().isEmpty()) {
            throw new IllegalArgumentException("SKILL.md frontmatter 缺少 name");
        }
        java.util.Map<String, Object> manifest = new java.util.LinkedHashMap<>();
        manifest.put("id", name.toString().trim());
        manifest.put("name", name.toString().trim());
        manifest.put("version", "1.0.0");
        manifest.put("tier", "PROMPT");
        manifest.put("author", "SKILL.md 自动转换导入");
        manifest.put("description", description != null ? description.toString() : "");
        manifest.put("promptSection", body);
        return new org.yaml.snakeyaml.Yaml().dump(manifest);
    }

    private void validateScriptsExist(SkillManifest manifest, Path packageRoot) {
        if (!manifest.hasScripts()) {
            return;
        }
        for (SkillScriptDecl script : manifest.getScripts()) {
            Path entry = packageRoot.resolve(script.getEntry()).normalize();
            if (!entry.startsWith(packageRoot) || !Files.isRegularFile(entry)) {
                throw new IllegalArgumentException("脚本入口缺失: " + script.getName()
                        + " -> " + script.getEntry());
            }
        }
    }

    /** chatContext 声明的数据域 key 须已注册（同 hook 白名单先例；注册中心缺席时跳过）。 */
    private void validateChatContextKeys(SkillManifest manifest) {
        if (chatContextRegistry == null || !manifest.hasChatContext()) {
            return;
        }
        for (String key : manifest.getChatContext()) {
            if (key == null || key.trim().isEmpty()) {
                continue;
            }
            if (!chatContextRegistry.hasKey(key.trim())) {
                throw new IllegalArgumentException("技能 " + manifest.getId()
                        + " chatContext 数据域未注册: " + key
                        + "（可用: " + chatContextRegistry.keys() + "）");
            }
        }
    }

    private static void copyDirectory(Path source, Path target) throws IOException {
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(source)) {
            for (Path item : stream) {
                if (Files.isSymbolicLink(item)) {
                    throw new IllegalArgumentException("技能包不能包含符号链接: " + item.getFileName());
                }
                Path dest = target.resolve(item.getFileName().toString());
                if (Files.isDirectory(item)) {
                    copyDirectory(item, dest);
                } else {
                    Files.createDirectories(dest.getParent());
                    Files.copy(item, dest, StandardCopyOption.REPLACE_EXISTING);
                }
            }
        }
    }

    private static void deleteRecursively(Path dir) throws IOException {
        if (!Files.exists(dir)) {
            return;
        }
        if (Files.isSymbolicLink(dir)) {
            Files.deleteIfExists(dir);
            return;
        }
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(dir)) {
            for (Path item : stream) {
                if (Files.isSymbolicLink(item)) {
                    Files.deleteIfExists(item);
                } else if (Files.isDirectory(item)) {
                    deleteRecursively(item);
                } else {
                    Files.deleteIfExists(item);
                }
            }
        }
        Files.deleteIfExists(dir);
    }

    private static int countFiles(Path dir) throws IOException {
        int count = 0;
        try (java.util.stream.Stream<Path> stream = Files.walk(dir)) {
            for (Path path : (Iterable<Path>) stream::iterator) {
                if (Files.isRegularFile(path)) {
                    count++;
                }
            }
        }
        return count;
    }

    private static byte[] readAllCapped(InputStream in, long maxBytes) throws IOException {
        java.io.ByteArrayOutputStream buffer = new java.io.ByteArrayOutputStream();
        byte[] chunk = new byte[8192];
        int read;
        long total = 0;
        while ((read = in.read(chunk)) != -1) {
            total += read;
            if (total > maxBytes) {
                throw new IllegalArgumentException("文件超过大小上限");
            }
            buffer.write(chunk, 0, read);
        }
        return buffer.toByteArray();
    }

    private static String sha256(byte[] bytes) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            StringBuilder hex = new StringBuilder();
            for (byte b : digest.digest(bytes)) {
                hex.append(Character.forDigit((b >> 4) & 0xF, 16))
                        .append(Character.forDigit(b & 0xF, 16));
            }
            return hex.toString();
        } catch (Exception e) {
            return "";
        }
    }
}
