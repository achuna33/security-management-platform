package com.codeaudit.code_audit_backend.vulnintel;

import org.springframework.data.jpa.repository.JpaRepository;

public interface CveMetadataRepository extends JpaRepository<CveMetadata, String> {

    long count();
}
