package com.audit.service;

import com.audit.model.RequirementDesignTemplate;
import com.audit.repository.RequirementDesignTemplateRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.Optional;

@Service
public class RequirementDesignTemplateService {
    private static final Logger logger = LoggerFactory.getLogger(RequirementDesignTemplateService.class);
    
    @Autowired
    private RequirementDesignTemplateRepository requirementDesignTemplateRepository;
    
    // 获取所有需求设计模板
    public List<RequirementDesignTemplate> getAllTemplates() {
        logger.debug("Fetching all requirement design templates");
        return requirementDesignTemplateRepository.findAll();
    }
    
    // 根据ID获取需求设计模板
    public Optional<RequirementDesignTemplate> getTemplateById(Long id) {
        logger.debug("Finding requirement design template by ID: {}", id);
        return requirementDesignTemplateRepository.findById(id);
    }
    
    // 根据类别获取需求设计模板
    public List<RequirementDesignTemplate> getTemplatesByCategory(String category) {
        logger.debug("Finding requirement design templates by category: {}", category);
        return requirementDesignTemplateRepository.findByCategory(category);
    }
    
    // 根据子类获取需求设计模板
    public List<RequirementDesignTemplate> getTemplatesBySubCategory(String subCategory) {
        logger.debug("Finding requirement design templates by subCategory: {}", subCategory);
        return requirementDesignTemplateRepository.findBySubCategory(subCategory);
    }
    
    // 根据项目类型获取需求设计模板
    public List<RequirementDesignTemplate> getTemplatesByProjectType(String projectType) {
        logger.debug("Finding requirement design templates by projectType: {}", projectType);
        return requirementDesignTemplateRepository.findByProjectType(projectType);
    }
    
    // 根据安全等级获取需求设计模板
    public List<RequirementDesignTemplate> getTemplatesBySecurityLevel(String securityLevel) {
        logger.debug("Finding requirement design templates by securityLevel: {}", securityLevel);
        return requirementDesignTemplateRepository.findBySecurityLevel(securityLevel);
    }
    
    // 根据类别和子类获取需求设计模板
    public List<RequirementDesignTemplate> getTemplatesByCategoryAndSubCategory(String category, String subCategory) {
        logger.debug("Finding requirement design templates by category: {} and subCategory: {}", category, subCategory);
        return requirementDesignTemplateRepository.findByCategoryAndSubCategory(category, subCategory);
    }
    
    // 创建需求设计模板
    public RequirementDesignTemplate createTemplate(RequirementDesignTemplate template) {
        logger.debug("Creating new requirement design template: {}", template);
        try {
            return requirementDesignTemplateRepository.save(template);
        } catch (Exception e) {
            logger.error("Error creating requirement design template: {}", e.getMessage());
            throw e;
        }
    }
    
    // 更新需求设计模板
    public Optional<RequirementDesignTemplate> updateTemplate(Long id, RequirementDesignTemplate templateDetails) {
        logger.debug("Updating requirement design template with ID: {}", id);
        return requirementDesignTemplateRepository.findById(id)
                .map(template -> {
                    template.setCategory(templateDetails.getCategory());
                    template.setSubCategory(templateDetails.getSubCategory());
                    template.setDetails(templateDetails.getDetails());
                    template.setProjectType(templateDetails.getProjectType());
                    template.setAccessType(templateDetails.getAccessType());
                    template.setClientType(templateDetails.getClientType());
                    template.setApplicationFunction(templateDetails.getApplicationFunction());
                    template.setSecurityLevel(templateDetails.getSecurityLevel());
                    template.setSecurityDesign(templateDetails.getSecurityDesign());
                    return requirementDesignTemplateRepository.save(template);
                });
    }
    
    // 删除需求设计模板
    public boolean deleteTemplate(Long id) {
        logger.debug("Deleting requirement design template with ID: {}", id);
        return requirementDesignTemplateRepository.findById(id)
                .map(template -> {
                    requirementDesignTemplateRepository.delete(template);
                    return true;
                })
                .orElse(false);
    }
}