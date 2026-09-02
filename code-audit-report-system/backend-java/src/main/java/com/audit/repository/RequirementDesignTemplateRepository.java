package com.audit.repository;

import com.audit.model.RequirementDesignTemplate;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface RequirementDesignTemplateRepository extends JpaRepository<RequirementDesignTemplate, Long> {
    List<RequirementDesignTemplate> findByCategory(String category);
    List<RequirementDesignTemplate> findBySubCategory(String subCategory);
    List<RequirementDesignTemplate> findByProjectType(String projectType);
    List<RequirementDesignTemplate> findBySecurityLevel(String securityLevel);
    List<RequirementDesignTemplate> findByCategoryAndSubCategory(String category, String subCategory);
}