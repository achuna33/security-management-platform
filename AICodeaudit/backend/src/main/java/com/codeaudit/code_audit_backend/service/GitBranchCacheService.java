package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.entity.GitBranchCache;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import com.codeaudit.code_audit_backend.repository.GitBranchCacheRepository;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.time.LocalDateTime;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Git 分支列表缓存服务。
 *
 * <p>双层缓存策略：
 * <ol>
 *   <li>内存层（ConcurrentHashMap）：同进程内超快命中，存储 url → {branches, expireMs}。</li>
 *   <li>持久层（git_branch_cache 表）：跨重启持久化，作为内存层 miss 时的 fallback。</li>
 * </ol>
 *
 * <p>有效期由 env_variables 表中的 {@code Branches_Overtime} 字段控制（单位秒，默认 3600）。
 */
@Service
@Slf4j
@RequiredArgsConstructor
public class GitBranchCacheService {

    private static final String ENV_KEY_OVERTIME = "Branches_Overtime";
    private static final long DEFAULT_OVERTIME_SECONDS = 3600L;

    private final GitBranchCacheRepository gitBranchCacheRepository;
    private final EnvVariableRepository envVariableRepository;
    private final ObjectMapper objectMapper;

    /** 内存层：key=repoUrl, value=[branches, expireEpochMs] */
    private final Map<String, Object[]> memCache = new ConcurrentHashMap<>();

    // -------------------------------------------------------------------------
    // Public API
    // -------------------------------------------------------------------------

    /**
     * 从缓存中获取分支列表。若缓存不存在或已过期，返回 empty Optional（调用方须实际获取后调用 put）。
     */
    @SuppressWarnings("unchecked")
    public Optional<List<String>> get(String repositoryUrl) {
        if (!StringUtils.hasText(repositoryUrl)) return Optional.empty();

        // 1. 内存层
        Object[] entry = memCache.get(repositoryUrl);
        if (entry != null) {
            long expireMs = (Long) entry[1];
            if (System.currentTimeMillis() < expireMs) {
                log.debug("[BranchCache] memory hit: url={}", repositoryUrl);
                return Optional.of((List<String>) entry[0]);
            }
            memCache.remove(repositoryUrl);
        }

        // 2. DB 层
        Optional<GitBranchCache> dbEntry = gitBranchCacheRepository.findValidByRepositoryUrl(
                repositoryUrl, LocalDateTime.now());
        if (dbEntry.isPresent()) {
            List<String> branches = parseBranchJson(dbEntry.get().getBranches());
            if (!branches.isEmpty()) {
                long expireMs = toEpochMs(dbEntry.get().getExpireTime());
                memCache.put(repositoryUrl, new Object[]{branches, expireMs});
                log.debug("[BranchCache] db hit: url={}, count={}", repositoryUrl, branches.size());
                return Optional.of(branches);
            }
        }

        return Optional.empty();
    }

    /**
     * 将分支列表写入缓存（内存层 + DB 层）。
     */
    @Transactional
    public void put(String repositoryUrl, List<String> branches) {
        if (!StringUtils.hasText(repositoryUrl) || branches == null) return;

        long overtime = resolveOvertimeSeconds();
        LocalDateTime expireTime = LocalDateTime.now().plusSeconds(overtime);

        // 序列化
        String json;
        try {
            json = objectMapper.writeValueAsString(branches);
        } catch (Exception e) {
            log.warn("[BranchCache] failed to serialize branches for url={}", repositoryUrl, e);
            return;
        }

        // DB 层：upsert
        Optional<GitBranchCache> existing = gitBranchCacheRepository.findByRepositoryUrl(repositoryUrl);
        if (existing.isPresent()) {
            GitBranchCache cache = existing.get();
            cache.setBranches(json);
            cache.setLastUpdateTime(LocalDateTime.now());
            cache.setExpireTime(expireTime);
            gitBranchCacheRepository.save(cache);
        } else {
            gitBranchCacheRepository.save(GitBranchCache.builder()
                    .repositoryUrl(repositoryUrl)
                    .branches(json)
                    .lastUpdateTime(LocalDateTime.now())
                    .expireTime(expireTime)
                    .build());
        }

        // 内存层
        memCache.put(repositoryUrl, new Object[]{branches, toEpochMs(expireTime)});
        log.info("[BranchCache] cached: url={}, count={}, overtimeSec={}", repositoryUrl, branches.size(), overtime);
    }

    /** 主动使某 URL 的缓存失效（内存 + DB） */
    @Transactional
    public void invalidate(String repositoryUrl) {
        if (!StringUtils.hasText(repositoryUrl)) return;
        memCache.remove(repositoryUrl);
        gitBranchCacheRepository.findByRepositoryUrl(repositoryUrl)
                .ifPresent(c -> gitBranchCacheRepository.delete(c));
        log.info("[BranchCache] invalidated: url={}", repositoryUrl);
    }

    /** 定期清理 DB 中过期条目（可由定时任务调用） */
    @Transactional
    public int cleanExpired() {
        int deleted = gitBranchCacheRepository.deleteExpired(LocalDateTime.now());
        log.info("[BranchCache] cleaned expired db entries: count={}", deleted);
        return deleted;
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    /** 读取 env_variables.Branches_Overtime，失败则使用默认值 3600 */
    private long resolveOvertimeSeconds() {
        try {
            return envVariableRepository.findByVarName(ENV_KEY_OVERTIME)
                    .filter(ev -> ev.isEnabled() && StringUtils.hasText(ev.getVarValue()))
                    .map(ev -> {
                        try { return Long.parseLong(ev.getVarValue().trim()); }
                        catch (NumberFormatException e) { return DEFAULT_OVERTIME_SECONDS; }
                    })
                    .orElse(DEFAULT_OVERTIME_SECONDS);
        } catch (Exception e) {
            return DEFAULT_OVERTIME_SECONDS;
        }
    }

    private List<String> parseBranchJson(String json) {
        if (!StringUtils.hasText(json)) return Collections.emptyList();
        try {
            return objectMapper.readValue(json, new TypeReference<List<String>>() {});
        } catch (Exception e) {
            log.warn("[BranchCache] failed to parse branch json", e);
            return Collections.emptyList();
        }
    }

    private long toEpochMs(LocalDateTime ldt) {
        return ldt.atZone(java.time.ZoneId.systemDefault()).toInstant().toEpochMilli();
    }
}
