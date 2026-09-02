package com.audit.passwordaudit.repository;

import com.audit.passwordaudit.model.PasswordAuditTask;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface PasswordAuditTaskRepository extends JpaRepository<PasswordAuditTask, Long> {
    List<PasswordAuditTask> findAllByOrderByCreatedAtDesc();

    List<PasswordAuditTask> findByStatusOrderByCreatedAtDesc(String status);
}
