package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.entity.RepositoryBranchCache;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface RepositoryBranchCacheRepository extends JpaRepository<RepositoryBranchCache, Long> {

    Optional<RepositoryBranchCache> findByRepositoryIdAndBranchName(Long repositoryId, String branchName);

    @Modifying
    @Query("DELETE FROM RepositoryBranchCache r WHERE r.repositoryId = :repoId")
    void deleteByRepositoryId(@Param("repoId") Long repositoryId);
}
