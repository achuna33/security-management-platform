package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.entity.AiPurposeBinding;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface AiPurposeBindingRepository extends JpaRepository<AiPurposeBinding, String> {

    List<AiPurposeBinding> findByEntryId(Long entryId);

    long countByEntryId(Long entryId);
}
