package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.entity.CodeStoreImportState;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

@Repository
public interface CodeStoreImportStateRepository extends JpaRepository<CodeStoreImportState, Long> {
}
