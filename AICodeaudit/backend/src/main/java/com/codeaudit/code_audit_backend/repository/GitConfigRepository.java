package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.GitConfig;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

@Repository
public interface GitConfigRepository extends JpaRepository<GitConfig, Long> {
}
