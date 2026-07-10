package com.audit.repository;

import com.audit.model.BusinessLine;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface BusinessLineRepository extends JpaRepository<BusinessLine, Long> {
    Optional<BusinessLine> findByName(String name);

    boolean existsByName(String name);

    List<BusinessLine> findByTypeOrderBySortOrderAscNameAsc(String type);

    List<BusinessLine> findByParentIdOrderBySortOrderAscNameAsc(Long parentId);

    List<BusinessLine> findAllByOrderBySortOrderAscNameAsc();
}
