package com.audit.service;

import com.audit.model.Template;
import com.audit.repository.TemplateRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.Optional;

@Service
public class TemplateService {
    private static final Logger logger = LoggerFactory.getLogger(TemplateService.class);
    
    @Autowired
    private TemplateRepository templateRepository;
    
    // 获取所有模板
    public List<Template> getAllTemplates() {
        logger.debug("Fetching all templates");
        return templateRepository.findAll();
    }
    
    // 根据ID获取模板
    public Optional<Template> getTemplateById(Long id) {
        logger.debug("Finding template by ID: {}", id);
        return templateRepository.findById(id);
    }
    
    // 根据类型获取模板
    public List<Template> getTemplatesByType(String type) {
        logger.debug("Finding templates by type: {}", type);
        return templateRepository.findByType(type);
    }
    
    // 获取默认模板
    public Optional<Template> getDefaultTemplate(String type) {
        logger.debug("Finding default template for type: {}", type);
        return templateRepository.findByTypeAndIsDefault(type, true);
    }
    
    // 根据名称获取模板
    public Optional<Template> getTemplateByName(String name) {
        logger.debug("Finding template by name: {}", name);
        return templateRepository.findByName(name);
    }
    
    // 创建模板
    public Template createTemplate(Template template) {
        logger.info("Creating new template: {}", template.getName());
        // 如果设置为默认模板，需要先将其他同类型模板设置为非默认
        if (template.getIsDefault()) {
            List<Template> existingTemplates = templateRepository.findByType(template.getType());
            for (Template existingTemplate : existingTemplates) {
                existingTemplate.setIsDefault(false);
                templateRepository.save(existingTemplate);
            }
        }
        return templateRepository.save(template);
    }
    
    // 更新模板
    public Optional<Template> updateTemplate(Long id, Template templateDetails) {
        logger.info("Updating template with ID: {}", id);
        return templateRepository.findById(id)
                .map(template -> {
                    // 更新模板字段
                    template.setName(templateDetails.getName());
                    template.setDescription(templateDetails.getDescription());
                    template.setContent(templateDetails.getContent());
                    template.setType(templateDetails.getType());
                    
                    // 如果设置为默认模板，需要先将其他同类型模板设置为非默认
                    if (templateDetails.getIsDefault() && !template.getIsDefault()) {
                        List<Template> existingTemplates = templateRepository.findByType(template.getType());
                        for (Template existingTemplate : existingTemplates) {
                            existingTemplate.setIsDefault(false);
                            templateRepository.save(existingTemplate);
                        }
                        template.setIsDefault(true);
                    }
                    
                    return templateRepository.save(template);
                });
    }
    
    // 删除模板
    public boolean deleteTemplate(Long id) {
        logger.info("Deleting template with ID: {}", id);
        return templateRepository.findById(id)
                .map(template -> {
                    templateRepository.delete(template);
                    return true;
                })
                .orElse(false);
    }
}