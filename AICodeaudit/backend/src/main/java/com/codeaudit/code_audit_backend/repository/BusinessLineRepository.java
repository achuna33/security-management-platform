package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.entity.BusinessLine;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface BusinessLineRepository extends JpaRepository<BusinessLine, Long> {

    Optional<BusinessLine> findByName(String name);

    boolean existsByName(String name);

    boolean existsByNameAndIdNot(String name, Long id);
}
