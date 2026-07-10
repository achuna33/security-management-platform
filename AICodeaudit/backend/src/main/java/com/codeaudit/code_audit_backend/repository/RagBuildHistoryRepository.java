package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.entity.RagBuildHistory;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Repository
public interface RagBuildHistoryRepository extends JpaRepository<RagBuildHistory, Long> {
    List<RagBuildHistory> findByProjectIdOrderByStartedAtDesc(Long projectId, Pageable pageable);

    @Modifying
    @Transactional
    void deleteByProjectId(Long projectId);
}

