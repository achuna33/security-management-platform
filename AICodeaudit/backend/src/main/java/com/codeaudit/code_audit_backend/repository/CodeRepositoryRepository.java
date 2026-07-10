package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.entity.CodeRepository;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

/**
 * 代码仓库数据访问层
 */
@Repository
public interface CodeRepositoryRepository extends JpaRepository<CodeRepository, Long> {

    /**
     * 根据系统名称查询仓库列表
     */
    List<CodeRepository> findBySystemName(String systemName);

    /**
     * 根据系统名称查询仓库列表（分页）
     */
    Page<CodeRepository> findBySystemName(String systemName, Pageable pageable);

    /**
     * 根据系统名称和仓库地址查询仓库
     * 用于检查同一个系统中是否有重复的git地址
     */
    Optional<CodeRepository> findBySystemNameAndRepositoryUrl(String systemName, String repositoryUrl);

    /**
     * 检查同一个系统中是否已存在该仓库地址
     */
    boolean existsBySystemNameAndRepositoryUrl(String systemName, String repositoryUrl);

    /**
     * 根据状态查询仓库列表
     */
    List<CodeRepository> findByStatus(String status);

    /**
     * 根据系统名称和状态查询仓库列表
     */
    List<CodeRepository> findBySystemNameAndStatus(String systemName, String status);

    /**
     * 搜索仓库（按仓库名称或地址模糊查询）
     */
    @Query("SELECT r FROM CodeRepository r WHERE " +
           "(:search IS NULL OR r.repositoryName LIKE %:search% OR r.repositoryUrl LIKE %:search%) AND " +
           "(:systemName IS NULL OR r.systemName = :systemName) AND " +
           "(:status IS NULL OR r.status = :status)")
    Page<CodeRepository> searchRepositories(
            @Param("search") String search,
            @Param("systemName") String systemName,
            @Param("status") String status,
            Pageable pageable
    );

    /**
     * 获取所有系统名称列表（去重）
     */
    @Query("SELECT DISTINCT r.systemName FROM CodeRepository r ORDER BY r.systemName")
    List<String> findAllSystemNames();

    /**
     * 根据系统名称统计仓库数量
     */
    long countBySystemName(String systemName);

    /**
     * 根据系统名称和状态统计仓库数量
     */
    long countBySystemNameAndStatus(String systemName, String status);
}
