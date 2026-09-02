package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.entity.System;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface SystemRepository extends JpaRepository<System, Long> {

    long countByBusinessLineEntityId(Long businessLineId);

    Optional<System> findFirstBySystemNameAndSystemShortNameOrderByIdAsc(String systemName, String systemShortName);

    Optional<System> findFirstBySystemNameIgnoreCaseAndSystemShortNameIgnoreCaseAndBusinessLineEntity_NameIgnoreCaseOrderByIdAsc(
            String systemName, String systemShortName, String businessLine);
}
