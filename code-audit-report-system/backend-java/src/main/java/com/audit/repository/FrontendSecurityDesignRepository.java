package com.audit.repository;

import com.audit.model.FrontendApplicationType;
import com.audit.model.FrontendSecurityDesign;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface FrontendSecurityDesignRepository extends JpaRepository<FrontendSecurityDesign, Long> {
    List<FrontendSecurityDesign> findAllByOrderByApplicationTypeAscCategoryAscDesignPointAsc();

    List<FrontendSecurityDesign> findByApplicationTypeOrderByCategoryAscDesignPointAsc(
            FrontendApplicationType applicationType);
}
