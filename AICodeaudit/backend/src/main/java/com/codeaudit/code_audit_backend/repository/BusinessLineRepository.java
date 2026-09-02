package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.entity.BusinessLine;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;
import java.util.List;

@Repository
public interface BusinessLineRepository extends JpaRepository<BusinessLine, Long> {

    List<BusinessLine> findAllByOrderBySortOrderAscNameAsc();

    Optional<BusinessLine> findByName(String name);

    boolean existsByName(String name);

    boolean existsByNameAndIdNot(String name, Long id);
}
