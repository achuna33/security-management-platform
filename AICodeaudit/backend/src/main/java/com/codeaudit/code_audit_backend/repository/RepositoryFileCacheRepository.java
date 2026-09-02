package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.entity.RepositoryFileCache;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface RepositoryFileCacheRepository extends JpaRepository<RepositoryFileCache, Long> {

    /** 查询某仓库某分支某父路径下的直接子项（path 以 parentPath/ 开头且不含更深的 /） */
    @Query("SELECT r FROM RepositoryFileCache r WHERE r.repositoryId = :repoId AND r.branch = :branch " +
           "AND r.path LIKE :prefix% AND r.path NOT LIKE :deeper%")
    List<RepositoryFileCache> findDirectChildren(
            @Param("repoId") Long repositoryId,
            @Param("branch") String branch,
            @Param("prefix") String prefix,
            @Param("deeper") String deeper);

    /** 查询根目录直接子项（path 不含 /） */
    @Query("SELECT r FROM RepositoryFileCache r WHERE r.repositoryId = :repoId AND r.branch = :branch " +
           "AND r.path NOT LIKE '%/%'")
    List<RepositoryFileCache> findRootChildren(
            @Param("repoId") Long repositoryId,
            @Param("branch") String branch);

    Optional<RepositoryFileCache> findByRepositoryIdAndBranchAndPath(
            Long repositoryId, String branch, String path);

    List<RepositoryFileCache> findByRepositoryIdAndBranch(Long repositoryId, String branch);

    /** 将某仓库某分支的全部缓存标记为 stale */
    @Modifying
    @Query("UPDATE RepositoryFileCache r SET r.cacheStatus = 'stale', r.updateTime = CURRENT_TIMESTAMP " +
           "WHERE r.repositoryId = :repoId AND r.branch = :branch")
    int markStale(@Param("repoId") Long repositoryId, @Param("branch") String branch);

    /** 删除某仓库某分支的全部缓存条目 */
    @Modifying
    @Query("DELETE FROM RepositoryFileCache r WHERE r.repositoryId = :repoId AND r.branch = :branch")
    int deleteByRepositoryIdAndBranch(@Param("repoId") Long repositoryId, @Param("branch") String branch);

    /** 删除某仓库的全部缓存条目 */
    @Modifying
    void deleteByRepositoryId(Long repositoryId);
}
