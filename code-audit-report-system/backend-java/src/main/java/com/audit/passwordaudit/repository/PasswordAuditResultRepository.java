package com.audit.passwordaudit.repository;

import com.audit.passwordaudit.model.PasswordAuditResult;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Repository
public interface PasswordAuditResultRepository extends JpaRepository<PasswordAuditResult, Long> {
    Page<PasswordAuditResult> findByTaskIdOrderByRowNoAscIdAsc(Long taskId, Pageable pageable);

    List<PasswordAuditResult> findByTaskIdOrderByRowNoAscIdAsc(Long taskId);

    long countByTaskId(Long taskId);

    @Transactional
    void deleteByTaskId(Long taskId);
}
