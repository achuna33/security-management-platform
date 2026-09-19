package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.entity.AiProviderEntry;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface AiProviderEntryRepository extends JpaRepository<AiProviderEntry, Long> {

    boolean existsByEntryName(String entryName);

    boolean existsByEntryNameAndIdNot(String entryName, Long id);

    Optional<AiProviderEntry> findFirstByOrderByIdAsc();
}
