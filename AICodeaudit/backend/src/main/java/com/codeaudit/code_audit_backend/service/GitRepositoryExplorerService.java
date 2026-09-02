package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.dto.git.GitCommitDTO;
import com.codeaudit.code_audit_backend.dto.git.GitDiffSummaryDTO;
import com.codeaudit.code_audit_backend.dto.git.GitFileContentDTO;
import com.codeaudit.code_audit_backend.dto.git.GitFileDiffDTO;
import com.codeaudit.code_audit_backend.dto.git.GitTreeItemDTO;
import com.codeaudit.code_audit_backend.entity.CodeRepository;
import com.codeaudit.code_audit_backend.entity.Credential;
import com.codeaudit.code_audit_backend.repository.CodeRepositoryRepository;
import com.codeaudit.code_audit_backend.repository.CredentialRepository;
import com.codeaudit.code_audit_backend.utils.GitAuthenticationSupport;
import com.codeaudit.code_audit_backend.utils.RepositoryStoragePaths;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.stream.Collectors;

/**
 * Git 仓库探查服务。
 *
 * <p>维护每个仓库的本地裸镜像（{uploadFilePath}/repositories/{repoId}.git），
 * 避免每次请求重新完整 clone。操作前先 fetch（60s 内免刷新），并发通过 per-repo 读写锁保护。</p>
 */
@Service
@Slf4j
@RequiredArgsConstructor
public class GitRepositoryExplorerService {

    /** 单文件内联展示最大字节数（5 MB） */
    private static final long MAX_INLINE_SIZE = 5 * 1024 * 1024L;

    /** 镜像 fetch 最小间隔（毫秒） */
    private static final long MIRROR_FRESHNESS_MS = 60_000L;

    /** Diff 条目数量上限（防止超大 diff 撑爆内存） */
    private static final int MAX_DIFF_FILES = 200;

    private static final long COMMAND_TIMEOUT_SECONDS = 120L;
    private static final String HTTP_VERSION_11 = "HTTP/1.1";

    private final CodeRepositoryRepository codeRepositoryRepository;
    private final CredentialRepository credentialRepository;
    private final GitBranchCacheService branchCacheService;
    private final GitRepositoryCacheService repoCacheService;

    @Value("${uploadFilePath}")
    private String uploadFilePath;

    /** per-repo 读写锁 */
    private final Map<Long, ReentrantReadWriteLock> repoLocks = new ConcurrentHashMap<>();

    /** per-repo 上次 fetch 时间戳 */
    private final Map<Long, Long> lastFetchTime = new ConcurrentHashMap<>();

    // -------------------------------------------------------------------------
    // Public API
    // -------------------------------------------------------------------------

    /**
     * 列出仓库的所有远端分支名称。
     * 优先从 GitBranchCacheService（内存 + DB）命中，Miss 时从镜像获取并写入缓存。
     */
    public List<String> listBranches(Long repoId) throws IOException {
        // 1. 获取仓库 URL 作为缓存键
        CodeRepository repo = codeRepositoryRepository.findById(repoId)
                .orElseThrow(new java.util.function.Supplier<IllegalArgumentException>() {
                    @Override
                    public IllegalArgumentException get() {
                        return new IllegalArgumentException("仓库不存在: id=" + repoId);
                    }
                });
        String repoUrl = repo.getRepositoryUrl();

        // 2. 命中缓存
        java.util.Optional<List<String>> cached = branchCacheService.get(repoUrl);
        if (cached.isPresent()) {
            log.debug("[Explorer] listBranches cache hit: repoId={}", repoId);
            return cached.get();
        }

        // 3. Miss：从本地裸镜像读取
        ensureMirror(repoId);
        Path mirrorPath = mirrorPath(repoId);
        String output = git(mirrorPath, "branch", "-r", "--format=%(refname:short)");
        List<String> branches = Arrays.stream(output.split("\\R"))
                .map(String::trim)
                .filter(new java.util.function.Predicate<String>() {
                    @Override
                    public boolean test(String s) {
                        return StringUtils.hasText(s) && !s.contains("HEAD");
                    }
                })
                .map(new java.util.function.Function<String, String>() {
                    @Override
                    public String apply(String s) {
                        int slash = s.indexOf('/');
                        return slash >= 0 ? s.substring(slash + 1) : s;
                    }
                })
                .distinct()
                .sorted(String.CASE_INSENSITIVE_ORDER)
                .collect(Collectors.toList());

        // 4. 写入缓存
        branchCacheService.put(repoUrl, branches);
        return branches;
    }

    /**
     * 列出指定分支、路径下的文件/目录列表。
     * 优先从 DB 缓存读取；Miss 时从镜像获取并写入缓存，同时检测分支 commit 是否变化触发刷新。
     *
     * @param path 相对路径，空串表示根目录
     */
    public List<GitTreeItemDTO> listTree(Long repoId, String branch, String path) throws IOException {
        String safeBranchForCache = (branch == null || branch.trim().isEmpty()) ? "HEAD" : branch.trim();

        // 1. 检查分支 commit 是否变化（需要先确保镜像存在）
        ensureMirror(repoId);
        Path mirrorPath = mirrorPath(repoId);
        String currentCommit = getCurrentCommitHash(mirrorPath, safeBranchForCache);
        java.util.Optional<String> cachedCommit = repoCacheService.getCachedBranchCommit(repoId, safeBranchForCache);
        if (cachedCommit.isPresent() && !cachedCommit.get().equals(currentCommit)) {
            log.info("[Explorer] branch commit changed, refreshing cache: repoId={} branch={}", repoId, safeBranchForCache);
            repoCacheService.refreshBranchCache(repoId, safeBranchForCache, currentCommit);
        } else if (!cachedCommit.isPresent() && StringUtils.hasText(currentCommit)) {
            // 首次：记录 commit 但不刷新（缓存此时为空，正常走 Git 读取）
            repoCacheService.refreshBranchCache(repoId, safeBranchForCache, currentCommit);
        }

        // 2. 从 DB 缓存读取
        List<GitTreeItemDTO> cached = repoCacheService.getCachedTree(repoId, safeBranchForCache, path == null ? "" : path.trim());
        if (!cached.isEmpty()) {
            log.debug("[Explorer] listTree cache hit: repoId={} branch={} path={}", repoId, safeBranchForCache, path);
            return cached;
        }

        // 3. Miss：从裸镜像读取
        String safeBranch = sanitizeBranch(branch);
        String safePath = (path == null || path.trim().isEmpty()) ? "" : path.trim();

        // git ls-tree -l --name-only <branch>:<path>/
        String treeRef = safeBranch + ":" + (safePath.isEmpty() ? "" : safePath + "/");
        String output = git(mirrorPath, "ls-tree", "-l", treeRef);

        List<GitTreeItemDTO> items = new ArrayList<>();
        for (String line : output.split("\\R")) {
            line = line.trim();
            if (line.isEmpty()) continue;
            // format: <mode> <type> <hash> <size>\t<name>
            int tab = line.indexOf('\t');
            if (tab < 0) continue;
            String meta = line.substring(0, tab).trim();
            String name = line.substring(tab + 1).trim();
            if (name.isEmpty()) continue;

            String[] parts = meta.split("\\s+");
            if (parts.length < 4) continue;
            String type = parts[1];   // blob / tree
            String sizeStr = parts[3]; // "-" for trees
            long size = 0;
            if (!"-".equals(sizeStr)) {
                try { size = Long.parseLong(sizeStr); } catch (NumberFormatException ignored) { }
            }

            String fullPath = safePath.isEmpty() ? name : safePath + "/" + name;
            GitTreeItemDTO item = GitTreeItemDTO.builder()
                    .name(name)
                    .path(fullPath)
                    .type(type)
                    .size(size)
                    .build();
            // 获取最近一次提交元数据（单独一条 git log）
            fillLastCommit(mirrorPath, safeBranch, fullPath, item);
            items.add(item);
        }
        // 目录在前，文件在后
        items.sort(new java.util.Comparator<GitTreeItemDTO>() {
            @Override
            public int compare(GitTreeItemDTO a, GitTreeItemDTO b) {
                if ("tree".equals(a.getType()) && !"tree".equals(b.getType())) return -1;
                if (!"tree".equals(a.getType()) && "tree".equals(b.getType())) return 1;
                return a.getName().compareToIgnoreCase(b.getName());
            }
        });

        // 4. 写入 DB 缓存
        if (!items.isEmpty()) {
            repoCacheService.putCachedTree(repoId, safeBranchForCache, items);
        }
        return items;
    }

    /** 获取指定分支当前最新 commit hash（短 hash），失败返回空串 */
    private String getCurrentCommitHash(Path mirrorPath, String branch) {
        try {
            return git(mirrorPath, "rev-parse", "--short", sanitizeBranch(branch)).trim();
        } catch (Exception e) {
            return "";
        }
    }

    /**
     * 获取文件内容。
     * 优先从磁盘缓存读取；Miss 时从裸镜像读取并写入磁盘缓存。
     * 超过 5MB 或二进制文件不缓存，直接返回截断/二进制标志。
     */
    public GitFileContentDTO getFileContent(Long repoId, String branch, String path) throws IOException {
        ensureMirror(repoId);
        Path mirrorPath = mirrorPath(repoId);
        String safeBranch = sanitizeBranch(branch);
        String safePath = path == null ? "" : path.trim();
        String name = safePath.contains("/") ? safePath.substring(safePath.lastIndexOf('/') + 1) : safePath;

        // 最近一次提交信息（先获取，用于元数据响应）
        String[] lastCommit = getLastCommitFields(mirrorPath, safeBranch, safePath);

        // 先获取文件字节大小（检查文件是否存在）
        String sizeOutput;
        try {
            sizeOutput = git(mirrorPath, "cat-file", "-s", safeBranch + ":" + safePath);
        } catch (IllegalStateException e) {
            throw new IllegalArgumentException("文件不存在: " + safePath);
        }
        long size = 0;
        try { size = Long.parseLong(sizeOutput.trim()); } catch (NumberFormatException ignored) { }

        if (size > MAX_INLINE_SIZE) {
            return GitFileContentDTO.builder()
                    .path(safePath).name(name).size(size)
                    .truncated(true).binary(false).encoding("utf-8")
                    .lastCommitHash(lastCommit[0]).lastCommitMessage(lastCommit[1])
                    .lastCommitAuthor(lastCommit[2]).lastCommitTime(lastCommit[3])
                    .build();
        }

        // 磁盘缓存命中
        byte[] bytes = repoCacheService.getCachedFileBytes(repoId, safeBranch, safePath);
        if (bytes != null) {
            log.debug("[Explorer] getFileContent disk cache hit: repoId={} branch={} path={}", repoId, safeBranch, safePath);
        } else {
            // Miss：从裸镜像读取
            bytes = gitBytes(mirrorPath, "show", safeBranch + ":" + safePath);
            // 只缓存文本文件
            if (!isBinaryContent(bytes)) {
                repoCacheService.putCachedFileBytes(repoId, safeBranch, safePath, bytes);
            }
        }

        boolean isBinary = isBinaryContent(bytes);
        if (isBinary) {
            return GitFileContentDTO.builder()
                    .path(safePath).name(name).size(bytes.length)
                    .binary(true).truncated(false).encoding("binary")
                    .lastCommitHash(lastCommit[0]).lastCommitMessage(lastCommit[1])
                    .lastCommitAuthor(lastCommit[2]).lastCommitTime(lastCommit[3])
                    .build();
        }
        String content = new String(bytes, StandardCharsets.UTF_8);
        return GitFileContentDTO.builder()
                .path(safePath).name(name).size(bytes.length)
                .content(content).binary(false).truncated(false).encoding("utf-8")
                .lastCommitHash(lastCommit[0]).lastCommitMessage(lastCommit[1])
                .lastCommitAuthor(lastCommit[2]).lastCommitTime(lastCommit[3])
                .build();
    }

    /**
     * 获取文件提交历史，分页返回。
     */
    public List<GitCommitDTO> getFileHistory(Long repoId, String branch, String path,
                                              int page, int size) throws IOException {
        ensureMirror(repoId);
        Path mirrorPath = mirrorPath(repoId);
        String safeBranch = sanitizeBranch(branch);
        String safePath = path == null ? "" : path.trim();

        int skip = page * size;
        // format: hash|short|name|email|date|subject
        String fmt = "%H|%h|%an|%ae|%aI|%s";
        List<String> cmd = new ArrayList<>(Arrays.asList(
                "log", "--no-merges",
                "--format=" + fmt,
                "--skip=" + skip, "-n", String.valueOf(size),
                safeBranch
        ));
        if (StringUtils.hasText(safePath)) {
            cmd.add("--");
            cmd.add(safePath);
        }
        String output = git(mirrorPath, cmd.toArray(new String[0]));

        List<GitCommitDTO> commits = new ArrayList<>();
        for (String line : output.split("\\R")) {
            line = line.trim();
            if (line.isEmpty()) continue;
            String[] parts = line.split("\\|", 6);
            if (parts.length < 6) continue;
            commits.add(GitCommitDTO.builder()
                    .hash(parts[0]).shortHash(parts[1])
                    .authorName(parts[2]).authorEmail(parts[3])
                    .date(parts[4]).subject(parts[5]).message(parts[5])
                    .build());
        }
        return commits;
    }

    /**
     * 生成两个分支之间的 Diff 汇总。
     *
     * @param pathFilters 可选，限定 diff 的路径范围
     */
    public GitDiffSummaryDTO getDiff(Long repoId, String baseBranch, String targetBranch,
                                     List<String> pathFilters) throws IOException {
        ensureMirror(repoId);
        Path mirrorPath = mirrorPath(repoId);
        String safeBase = sanitizeBranch(baseBranch);
        String safeTarget = sanitizeBranch(targetBranch);

        // --stat 汇总
        List<String> statCmd = new ArrayList<>(Arrays.asList(
                "diff", "--stat", "--no-color",
                safeBase + "..." + safeTarget
        ));
        if (pathFilters != null && !pathFilters.isEmpty()) {
            statCmd.add("--");
            statCmd.addAll(pathFilters);
        }
        // 文件级别 name-status
        List<String> nameStatusCmd = new ArrayList<>(Arrays.asList(
                "diff", "--name-status", "--no-color",
                safeBase + "..." + safeTarget
        ));
        if (pathFilters != null && !pathFilters.isEmpty()) {
            nameStatusCmd.add("--");
            nameStatusCmd.addAll(pathFilters);
        }
        String nameStatusOutput = git(mirrorPath, nameStatusCmd.toArray(new String[0]));

        // 逐文件解析
        List<GitFileDiffDTO> fileDiffs = new ArrayList<>();
        int added = 0, modified = 0, deleted = 0, renamed = 0;
        int totalAdd = 0, totalDel = 0;
        boolean truncated = false;

        for (String line : nameStatusOutput.split("\\R")) {
            line = line.trim();
            if (line.isEmpty()) continue;
            if (fileDiffs.size() >= MAX_DIFF_FILES) {
                truncated = true;
                break;
            }
            String[] parts = line.split("\t", 3);
            if (parts.length < 2) continue;
            String status = parts[0].toUpperCase(Locale.ROOT);
            String filePath = parts[1];
            String oldPath = parts.length == 3 ? parts[2] : null;

            String changeType;
            if (status.startsWith("A")) { changeType = "ADDED"; added++; }
            else if (status.startsWith("M")) { changeType = "MODIFIED"; modified++; }
            else if (status.startsWith("D")) { changeType = "DELETED"; deleted++; }
            else if (status.startsWith("R")) { changeType = "RENAMED"; renamed++; filePath = oldPath != null ? oldPath : filePath; }
            else { changeType = "MODIFIED"; modified++; }

            // 获取该文件的 diff hunks（unified）
            List<String> hunks = getFileDiffHunks(mirrorPath, safeBase, safeTarget, filePath);
            // 统计行数
            int[] stats = countDiffLines(hunks);
            totalAdd += stats[0];
            totalDel += stats[1];

            fileDiffs.add(GitFileDiffDTO.builder()
                    .path(filePath).oldPath(oldPath).changeType(changeType)
                    .additions(stats[0]).deletions(stats[1]).hunks(hunks)
                    .build());
        }

        return GitDiffSummaryDTO.builder()
                .baseBranch(baseBranch).targetBranch(targetBranch)
                .changedFiles(fileDiffs.size())
                .totalAdditions(totalAdd).totalDeletions(totalDel)
                .addedFiles(added).modifiedFiles(modified)
                .deletedFiles(deleted).renamedFiles(renamed)
                .truncated(truncated).files(fileDiffs)
                .build();
    }

    // -------------------------------------------------------------------------
    // Mirror management
    // -------------------------------------------------------------------------

    /**
     * 确保本地裸镜像存在且相对新鲜（60s 内免 fetch）。
     */
    private void ensureMirror(Long repoId) throws IOException {
        RepositoryStoragePaths.ensureRootExists(uploadFilePath);
        CodeRepository repo = codeRepositoryRepository.findById(repoId)
                .orElseThrow(new java.util.function.Supplier<IllegalArgumentException>() {
                    @Override
                    public IllegalArgumentException get() {
                        return new IllegalArgumentException("仓库不存在: id=" + repoId);
                    }
                });

        Path mirrorDir = mirrorPath(repoId);
        ReentrantReadWriteLock lock = repoLocks.computeIfAbsent(repoId,
                new java.util.function.Function<Long, ReentrantReadWriteLock>() {
                    @Override
                    public ReentrantReadWriteLock apply(Long k) {
                        return new ReentrantReadWriteLock();
                    }
                });

        // 快速路径：镜像存在且新鲜
        if (Files.exists(mirrorDir)) {
            Long last = lastFetchTime.get(repoId);
            if (last != null && (System.currentTimeMillis() - last) < MIRROR_FRESHNESS_MS) {
                return;
            }
        }

        // 需要 clone 或 fetch，获取写锁
        lock.writeLock().lock();
        try {
            // Double-check
            if (Files.exists(mirrorDir)) {
                Long last = lastFetchTime.get(repoId);
                if (last != null && (System.currentTimeMillis() - last) < MIRROR_FRESHNESS_MS) {
                    return;
                }
                // fetch
                log.info("[GitExplorer] fetch mirror repoId={}", repoId);
                try {
                    try (GitAuthenticationSupport.Context auth = resolveAuth(repo, mirrorDir.getParent())) {
                        runGit(mirrorDir.getParent(), auth.getEnvironment(), true,
                                "--git-dir=" + mirrorDir.getFileName(),
                                "fetch", auth.getRepositoryUrl(), "--prune", "+refs/*:refs/*");
                    }
                } catch (IllegalStateException e) {
                    log.warn("[GitExplorer] fetch failed repoId={}, will try full re-clone. error={}", repoId, e.getMessage());
                    deleteRecursively(mirrorDir);
                    cloneMirror(repo, mirrorDir);
                }
            } else {
                cloneMirror(repo, mirrorDir);
            }
            lastFetchTime.put(repoId, System.currentTimeMillis());
        } finally {
            lock.writeLock().unlock();
        }
    }

    private void cloneMirror(CodeRepository repo, Path mirrorDir) throws IOException {
        Files.createDirectories(mirrorDir.getParent());
        log.info("[GitExplorer] clone mirror repoId={}", repo.getId());
        try (GitAuthenticationSupport.Context auth = resolveAuth(repo, mirrorDir.getParent())) {
            runGit(mirrorDir.getParent(), auth.getEnvironment(), true,
                    "clone", "--mirror", auth.getRepositoryUrl(), mirrorDir.toString());
        }
    }

    private GitAuthenticationSupport.Context resolveAuth(CodeRepository repo, Path tempDir) throws IOException {
        String rawUrl = repo.getRepositoryUrl();
        if (repo.getCredentialId() == null) {
            return GitAuthenticationSupport.build(rawUrl, null, tempDir);
        }
        Credential credential = credentialRepository.findById(repo.getCredentialId()).orElse(null);
        return GitAuthenticationSupport.build(rawUrl, credential, tempDir);
    }

    private Path mirrorPath(Long repoId) {
        return RepositoryStoragePaths.mirrorPath(uploadFilePath, repoId);
    }

    /**
     * 仓库删除后释放内存中的 per-repo 锁与时间戳缓存。
     */
    public void forgetRepository(Long repoId) {
        if (repoId == null) {
            return;
        }
        repoLocks.remove(repoId);
        lastFetchTime.remove(repoId);
    }

    // -------------------------------------------------------------------------
    // Helper methods
    // -------------------------------------------------------------------------

    private void fillLastCommit(Path mirrorPath, String branch, String filePath, GitTreeItemDTO item) {
        try {
            String[] fields = getLastCommitFields(mirrorPath, branch, filePath);
            item.setLastCommitHash(fields[0]);
            item.setLastCommitMessage(fields[1]);
            item.setLastCommitAuthor(fields[2]);
            item.setLastCommitTime(fields[3]);
        } catch (Exception e) {
            log.debug("[GitExplorer] fillLastCommit failed for {}: {}", filePath, e.getMessage());
        }
    }

    private String[] getLastCommitFields(Path mirrorPath, String branch, String filePath) throws IOException {
        String fmt = "%h|%s|%an|%aI";
        List<String> cmd = new ArrayList<>(Arrays.asList(
                "log", "-1", "--format=" + fmt, branch
        ));
        if (StringUtils.hasText(filePath)) {
            cmd.add("--");
            cmd.add(filePath);
        }
        String out = git(mirrorPath, cmd.toArray(new String[0]));
        String line = out.trim();
        if (line.isEmpty()) return new String[]{"", "", "", ""};
        String[] parts = line.split("\\|", 4);
        String hash = parts.length > 0 ? parts[0] : "";
        String msg  = parts.length > 1 ? parts[1] : "";
        String auth = parts.length > 2 ? parts[2] : "";
        String time = parts.length > 3 ? parts[3] : "";
        return new String[]{hash, msg, auth, time};
    }

    private List<String> getFileDiffHunks(Path mirrorPath, String base, String target, String filePath) {
        try {
            String output = git(mirrorPath, "diff", "--no-color", "-U3",
                    base + "..." + target, "--", filePath);
            // 拆分为 hunk 块（以 @@ 开头）
            List<String> hunks = new ArrayList<>();
            StringBuilder current = new StringBuilder();
            for (String line : output.split("\\R")) {
                if (line.startsWith("@@") && current.length() > 0) {
                    hunks.add(current.toString());
                    current = new StringBuilder();
                }
                current.append(line).append("\n");
            }
            if (current.length() > 0) hunks.add(current.toString());
            return hunks;
        } catch (Exception e) {
            log.debug("[GitExplorer] getFileDiffHunks failed for {}: {}", filePath, e.getMessage());
            return Collections.emptyList();
        }
    }

    private int[] countDiffLines(List<String> hunks) {
        int additions = 0, deletions = 0;
        for (String hunk : hunks) {
            for (String line : hunk.split("\\R")) {
                if (line.startsWith("+") && !line.startsWith("+++")) additions++;
                else if (line.startsWith("-") && !line.startsWith("---")) deletions++;
            }
        }
        return new int[]{additions, deletions};
    }

    private boolean isBinaryContent(byte[] bytes) {
        int checkLen = Math.min(bytes.length, 8000);
        for (int i = 0; i < checkLen; i++) {
            int b = bytes[i] & 0xFF;
            if (b == 0) return true;
        }
        return false;
    }

    private String sanitizeBranch(String branch) {
        if (!StringUtils.hasText(branch)) return "HEAD";
        // 防止 shell 注入：只允许 字母、数字、- _ / . ~
        String safe = branch.trim().replaceAll("[^a-zA-Z0-9\\-_/\\.~]", "");
        return safe.isEmpty() ? "HEAD" : safe;
    }

    // -------------------------------------------------------------------------
    // Git command execution（在 mirrorPath 的父目录下，用 --git-dir 指定裸仓库）
    // -------------------------------------------------------------------------

    /** 在裸仓库中执行 git 命令（自动注入 --git-dir） */
    private String git(Path mirrorPath, String... args) throws IOException {
        List<String> cmd = new ArrayList<>();
        cmd.add("git");
        cmd.add("--git-dir=" + mirrorPath.toAbsolutePath());
        cmd.addAll(Arrays.asList(args));
        return executeCommand(mirrorPath.getParent(), cmd.toArray(new String[0]));
    }

    /** 获取 git 命令的二进制输出（文件内容） */
    private byte[] gitBytes(Path mirrorPath, String... args) throws IOException {
        List<String> cmd = new ArrayList<>();
        cmd.add("git");
        cmd.add("--git-dir=" + mirrorPath.toAbsolutePath());
        cmd.addAll(Arrays.asList(args));
        return executeBytesCommand(mirrorPath.getParent(), cmd.toArray(new String[0]));
    }

    /** 在普通目录执行 git 命令，可注入弱网 HTTP 兼容参数。 */
    private void runGit(Path workDir, boolean resilientHttp, String... args) throws IOException {
        runGit(workDir, Collections.<String, String>emptyMap(), resilientHttp, args);
    }

    /** 在普通目录执行 git 命令，可注入认证环境与弱网 HTTP 兼容参数。 */
    private void runGit(Path workDir, Map<String, String> environment, boolean resilientHttp, String... args)
            throws IOException {
        List<String> cmd = new ArrayList<>();
        cmd.add("git");
        if (resilientHttp) {
            addResilientHttpOptions(cmd);
        }
        cmd.addAll(Arrays.asList(args));
        executeCommand(workDir, environment, cmd.toArray(new String[0]));
    }

    private void addResilientHttpOptions(List<String> command) {
        command.add("-c");
        command.add("http.version=" + HTTP_VERSION_11);
        command.add("-c");
        command.add("http.lowSpeedLimit=0");
        command.add("-c");
        command.add("http.lowSpeedTime=999");
        command.add("-c");
        command.add("http.postBuffer=524288000");
        command.add("-c");
        command.add("core.compression=0");
    }

    private String executeCommand(Path workDir, String... command) throws IOException {
        return new String(executeBytesCommand(workDir, command), StandardCharsets.UTF_8);
    }

    private String executeCommand(Path workDir, Map<String, String> environment, String... command) throws IOException {
        return new String(executeBytesCommand(workDir, environment, command), StandardCharsets.UTF_8);
    }

    private byte[] executeBytesCommand(Path workDir, String... command) throws IOException {
        return executeBytesCommand(workDir, Collections.<String, String>emptyMap(), command);
    }

    private byte[] executeBytesCommand(Path workDir, Map<String, String> environment, String... command)
            throws IOException {
        ProcessBuilder pb = new ProcessBuilder(command);
        pb.directory(workDir.toFile());
        pb.environment().put("GIT_TERMINAL_PROMPT", "0");
        pb.environment().put("GIT_LFS_SKIP_SMUDGE", "1");
        pb.environment().put("GIT_ASKPASS", "echo");
        pb.environment().put("SSH_ASKPASS", "echo");
        if (environment != null && !environment.isEmpty()) {
            pb.environment().putAll(environment);
        }
        pb.redirectErrorStream(true);
        Process process = pb.start();

        final ByteArrayOutputStream buf = new ByteArrayOutputStream();
        Thread reader = new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    byte[] b = new byte[8192];
                    int n;
                    while ((n = process.getInputStream().read(b)) != -1) {
                        buf.write(b, 0, n);
                    }
                } catch (IOException ignored) { }
            }
        });
        reader.setDaemon(true);
        reader.start();

        try {
            boolean finished = process.waitFor(COMMAND_TIMEOUT_SECONDS, TimeUnit.SECONDS);
            if (!finished) {
                process.destroyForcibly();
                throw new IllegalStateException("Git 命令超时（" + COMMAND_TIMEOUT_SECONDS + "s）: "
                        + Arrays.toString(command));
            }
            if (process.exitValue() != 0) {
                String out = buf.toString("UTF-8").trim();
                String sanitized = out.replaceAll("://[^\\s/@]+:[^\\s/@]+@", "://***:***@");
                throw new IllegalStateException("Git 命令失败 (exit=" + process.exitValue() + "): " + sanitized);
            }
            return buf.toByteArray();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Git 命令中断", e);
        }
    }

    private void deleteRecursively(Path path) {
        try {
            if (Files.notExists(path)) return;
            Files.walk(path)
                    .sorted(new java.util.Comparator<Path>() {
                        @Override
                        public int compare(Path a, Path b) {
                            return b.getNameCount() - a.getNameCount();
                        }
                    })
                    .forEach(new java.util.function.Consumer<Path>() {
                        @Override
                        public void accept(Path p) {
                            try { Files.deleteIfExists(p); } catch (IOException ignored) { }
                        }
                    });
        } catch (IOException ignored) { }
    }
}
