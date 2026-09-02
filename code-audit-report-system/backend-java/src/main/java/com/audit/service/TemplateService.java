package com.audit.service;

import com.audit.model.Template;
import com.audit.repository.TemplateRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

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
        normalize(template, true);
        // 如果设置为默认模板，需要先将其他同类型模板设置为非默认
        if (Boolean.TRUE.equals(template.getIsDefault())) {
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
                    String oldContent = template.getContent();
                    String oldType = template.getType();
                    // 更新模板字段
                    template.setName(templateDetails.getName());
                    template.setDescription(templateDetails.getDescription());
                    template.setContent(templateDetails.getContent());
                    template.setType(templateDetails.getType());
                    template.setStatus(templateDetails.getStatus());
                    normalize(template, false);
                    if (!equalsText(oldContent, template.getContent()) || !equalsText(oldType, template.getType())) {
                        template.setVersionNo(template.getVersionNo() == null ? 1 : template.getVersionNo() + 1);
                    }
                    
                    // 如果设置为默认模板，需要先将其他同类型模板设置为非默认
                    if (Boolean.TRUE.equals(templateDetails.getIsDefault()) && !Boolean.TRUE.equals(template.getIsDefault())) {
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

    public String previewTemplate(Long id) {
        Template template = templateRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("模板不存在，请刷新模板列表后重试"));
        return buildPreviewHtml(template);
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

    public String buildPreviewHtml(Template template) {
        String content = template != null && template.getContent() != null ? template.getContent() : "";
        String escaped = escapeHtml(content)
                .replace("${systemName}", "示例系统")
                .replace("${subsystemName}", "示例子系统")
                .replace("${vulnerabilityName}", "示例漏洞")
                .replace("${severity}", "高危")
                .replace("${owner}", "吴伟")
                .replace("${date}", "2026年08月04日")
                .replace("\n", "<br/>");
        return "<div class=\"template-preview\">" + escaped + "</div>";
    }

    private void normalize(Template template, boolean creating) {
        if (template == null) {
            throw new IllegalArgumentException("模板不能为空");
        }
        if (!StringUtils.hasText(template.getName())) {
            throw new IllegalArgumentException("模板名称不能为空");
        }
        if (!StringUtils.hasText(template.getType())) {
            throw new IllegalArgumentException("模板类型不能为空");
        }
        if (!StringUtils.hasText(template.getContent())) {
            throw new IllegalArgumentException("模板内容不能为空");
        }
        if (template.getIsDefault() == null) {
            template.setIsDefault(false);
        }
        if (creating || template.getVersionNo() == null || template.getVersionNo() < 1) {
            template.setVersionNo(1);
        }
        if (!StringUtils.hasText(template.getStatus())) {
            template.setStatus("draft");
        }
    }

    private boolean equalsText(String left, String right) {
        return left == null ? right == null : left.equals(right);
    }

    private String escapeHtml(String text) {
        return text.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;")
                .replace("'", "&#39;");
    }
}
