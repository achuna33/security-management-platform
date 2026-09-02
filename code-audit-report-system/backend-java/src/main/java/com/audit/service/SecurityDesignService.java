package com.audit.service;

import com.audit.model.SecurityDesign;
import java.util.List;
import java.util.Optional;

public interface SecurityDesignService {
    List<SecurityDesign> getAllSecurityDesigns();
    Optional<SecurityDesign> getSecurityDesignById(Long id);
    SecurityDesign createSecurityDesign(SecurityDesign securityDesign);
    SecurityDesign updateSecurityDesign(Long id, SecurityDesign securityDesignDetails);
    void deleteSecurityDesign(Long id);
    List<SecurityDesign> getSecurityDesignsByFirstCategory(String firstCategory);
    List<SecurityDesign> getSecurityDesignsBySecondCategory(String secondCategory);
    List<SecurityDesign> getSecurityDesignsBySubCategories(List<String> subCategories);
    List<String> getAllFirstCategories();
    List<String> getSecondCategoriesByFirstCategory(String firstCategory);
}