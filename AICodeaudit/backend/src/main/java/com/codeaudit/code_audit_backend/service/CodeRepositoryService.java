package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.entity.CodeRepository;
import com.codeaudit.code_audit_backend.repository.CodeRepositoryRepository;
import com.codeaudit.code_audit_backend.repository.GitBranchCacheRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;

/**
 * 代码仓库服务层
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class CodeRepositoryService {

    private final CodeRepositoryRepository repository;
    private final GitRepositoryCacheService gitRepositoryCacheService;
    private final GitRepositoryExplorerService gitRepositoryExplorerService;
    private final GitBranchCacheRepository gitBranchCacheRepository;

    /**
     * 获取所有系统名称列表
     */
    public List<String> getAllSystemNames() {
        return repository.findAllSystemNames();
    }

    /**
     * 根据系统名称获取仓库列表
     */
    public List<CodeRepository> getRepositoriesBySystemName(String systemName) {
        return repository.findBySystemName(systemName);
    }

    /**
     * 搜索仓库
     */
    public Page<CodeRepository> searchRepositories(String search, String systemName, String status, Pageable pageable) {
        return repository.searchRepositories(search, systemName, status, pageable);
    }

    /**
     * 根据ID获取仓库
     */
    public Optional<CodeRepository> getRepositoryById(Long id) {
        return repository.findById(id);
    }

    /**
     * 创建仓库
     * 同一个系统中不允许有重复的git地址
     */
    @Transactional
    public CodeRepository createRepository(CodeRepository repositoryEntity) {
        // 检查同一个系统中是否已存在该仓库地址
        if (repository.existsBySystemNameAndRepositoryUrl(
                repositoryEntity.getSystemName(), 
                repositoryEntity.getRepositoryUrl())) {
            throw new IllegalArgumentException(
                    "系统 [" + repositoryEntity.getSystemName() + "] 中已存在相同的仓库地址: " + 
                    repositoryEntity.getRepositoryUrl()
            );
        }

        repositoryEntity.setStatus(CodeRepository.RepositoryStatus.ACTIVE.getValue());
        repositoryEntity.setCreateTime(LocalDateTime.now());
        repositoryEntity.setUpdateTime(LocalDateTime.now());

        return repository.save(repositoryEntity);
    }

    /**
     * 更新仓库
     */
    @Transactional
    public CodeRepository updateRepository(Long id, CodeRepository repositoryEntity) {
        CodeRepository existingRepository = repository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("仓库不存在: " + id));

        // 如果修改了系统名称或仓库地址，需要检查唯一性约束
        if (!existingRepository.getSystemName().equals(repositoryEntity.getSystemName()) ||
            !existingRepository.getRepositoryUrl().equals(repositoryEntity.getRepositoryUrl())) {
            
            // 检查新的组合是否已存在（排除当前记录）
            Optional<CodeRepository> duplicate = repository.findBySystemNameAndRepositoryUrl(
                    repositoryEntity.getSystemName(), 
                    repositoryEntity.getRepositoryUrl()
            );
            
            if (duplicate.isPresent() && !duplicate.get().getId().equals(id)) {
                throw new IllegalArgumentException(
                        "系统 [" + repositoryEntity.getSystemName() + 
                        "] 中已存在相同的仓库地址: " + repositoryEntity.getRepositoryUrl()
                );
            }
        }

        // 更新字段
        existingRepository.setSystemName(repositoryEntity.getSystemName());
        existingRepository.setRepositoryName(repositoryEntity.getRepositoryName());
        existingRepository.setRepositoryUrl(repositoryEntity.getRepositoryUrl());
        existingRepository.setRepositoryType(repositoryEntity.getRepositoryType());
        existingRepository.setDescription(repositoryEntity.getDescription());
        existingRepository.setBranch(repositoryEntity.getBranch());
        existingRepository.setCredentialId(repositoryEntity.getCredentialId());
        existingRepository.setUpdateTime(LocalDateTime.now());

        return repository.save(existingRepository);
    }

    /**
     * 删除仓库
     */
    @Transactional
    public void deleteRepository(Long id) {
        CodeRepository repo = repository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("仓库不存在: " + id));
        purgeRepositoryRecord(repo);
    }

    /**
     * 删除系统时，按 system_name 级联清理 code_repositories 记录及 uploads/repositories 磁盘镜像。
     */
    @Transactional
    public void purgeRepositoriesBySystemName(String systemName) {
        if (systemName == null || systemName.trim().isEmpty()) {
            return;
        }
        List<CodeRepository> repos = repository.findBySystemName(systemName.trim());
        for (CodeRepository repo : repos) {
            purgeRepositoryRecord(repo);
        }
        log.info("[CodeRepository] purged repositories for systemName={} count={}", systemName, repos.size());
    }

    private void purgeRepositoryRecord(CodeRepository repo) {
        Long id = repo.getId();
        if (id == null) {
            return;
        }
        String repositoryUrl = repo.getRepositoryUrl();
        if (repositoryUrl != null && !repositoryUrl.trim().isEmpty()) {
            gitBranchCacheRepository.deleteByRepositoryUrl(repositoryUrl.trim());
        }
        gitRepositoryCacheService.purgeRepositoryStorage(id);
        gitRepositoryExplorerService.forgetRepository(id);
        repository.delete(repo);
    }

    /**
     * 更新仓库状态
     */
    @Transactional
    public CodeRepository updateRepositoryStatus(Long id, String status) {
        CodeRepository repositoryEntity = repository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("仓库不存在: " + id));
        
        repositoryEntity.setStatus(status);
        repositoryEntity.setUpdateTime(LocalDateTime.now());
        
        return repository.save(repositoryEntity);
    }

    /**
     * 同步仓库
     */
    @Transactional
    public CodeRepository syncRepository(Long id) {
        CodeRepository repositoryEntity = repository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("仓库不存在: " + id));

        // TODO: 实现实际的同步逻辑
        // 这里模拟同步操作
        repositoryEntity.setLastSyncTime(LocalDateTime.now());
        repositoryEntity.setLastSyncStatus("success");
        repositoryEntity.setUpdateTime(LocalDateTime.now());

        log.info("同步仓库: {}", repositoryEntity.getRepositoryName());
        
        return repository.save(repositoryEntity);
    }

    /**
     * 测试仓库连接
     */
    public boolean testConnection(Long id) {
        CodeRepository repositoryEntity = repository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("仓库不存在: " + id));

        // TODO: 实现实际的连接测试逻辑
        // 这里模拟连接测试
        log.info("测试仓库连接: {}", repositoryEntity.getRepositoryUrl());
        
        return true;
    }

    /**
     * 根据系统名称统计仓库数量
     */
    public long countBySystemName(String systemName) {
        return repository.countBySystemName(systemName);
    }
}
