package com.audit.controller;

import com.audit.dto.TemplateDto;
import com.audit.model.Template;
import com.audit.service.TemplateService;
import com.audit.util.ActionPermissions;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api/templates")
public class TemplateController {
    private static final Logger logger = LoggerFactory.getLogger(TemplateController.class);
    
    @Autowired
    private TemplateService templateService;
    
    // 获取所有模板
    @GetMapping
    public ResponseEntity<List<TemplateDto>> getAllTemplates() {
        logger.info("Fetching all templates");
        List<TemplateDto> templates = templateService.getAllTemplates().stream()
                .map(this::convertToDto)
                .collect(Collectors.toList());
        logger.info("Fetched {} templates", templates.size());
        return new ResponseEntity<>(templates, HttpStatus.OK);
    }
    
    // 根据ID获取模板
    @GetMapping("/{id}")
    public ResponseEntity<Object> getTemplateById(@PathVariable Long id) {
        logger.info("Fetching template by ID: {}", id);
        return templateService.getTemplateById(id)
                .map(template -> new ResponseEntity<Object>(convertToDto(template), HttpStatus.OK))
                .orElse(new ResponseEntity<Object>("Template not found", HttpStatus.NOT_FOUND));
    }
    
    // 根据类型获取模板
    @GetMapping("/type/{type}")
    public ResponseEntity<List<TemplateDto>> getTemplatesByType(@PathVariable String type) {
        logger.info("Fetching templates by type: {}", type);
        List<TemplateDto> templates = templateService.getTemplatesByType(type).stream()
                .map(this::convertToDto)
                .collect(Collectors.toList());
        logger.info("Fetched {} templates with type: {}", templates.size(), type);
        return new ResponseEntity<>(templates, HttpStatus.OK);
    }
    
    // 获取默认模板
    @GetMapping("/default/{type}")
    public ResponseEntity<Object> getDefaultTemplate(@PathVariable String type) {
        logger.info("Fetching default template for type: {}", type);
        return templateService.getDefaultTemplate(type)
                .map(template -> new ResponseEntity<Object>(convertToDto(template), HttpStatus.OK))
                .orElse(new ResponseEntity<Object>("Default template not found for type: " + type, HttpStatus.NOT_FOUND));
    }

    @GetMapping("/{id}/preview")
    public ResponseEntity<Object> previewTemplate(@PathVariable Long id) {
        return templateService.getTemplateById(id)
                .map(template -> {
                    TemplateDto dto = convertToDto(template);
                    dto.setPreviewHtml(templateService.buildPreviewHtml(template));
                    return new ResponseEntity<Object>(dto, HttpStatus.OK);
                })
                .orElse(new ResponseEntity<Object>("模板不存在，请刷新模板列表后重试", HttpStatus.NOT_FOUND));
    }
    
    // 创建模板
    @PostMapping
    @PreAuthorize(ActionPermissions.CAN_MANAGE_TEMPLATES)
    public ResponseEntity<TemplateDto> createTemplate(@RequestBody TemplateDto templateDto) {
        logger.info("Creating new template: {}", templateDto.getName());
        Template template = convertToEntity(templateDto);
        Template createdTemplate = templateService.createTemplate(template);
        return new ResponseEntity<>(convertToDto(createdTemplate), HttpStatus.CREATED);
    }
    
    // 更新模板
    @PutMapping("/{id}")
    @PreAuthorize(ActionPermissions.CAN_MANAGE_TEMPLATES)
    public ResponseEntity<Object> updateTemplate(@PathVariable Long id, @RequestBody TemplateDto templateDto) {
        logger.info("Updating template with ID: {}", id);
        Template templateDetails = convertToEntity(templateDto);
        return templateService.updateTemplate(id, templateDetails)
                .map(template -> new ResponseEntity<Object>(convertToDto(template), HttpStatus.OK))
                .orElse(new ResponseEntity<Object>("Template not found with ID: " + id, HttpStatus.NOT_FOUND));
    }
    
    // 删除模板
    @DeleteMapping("/{id}")
    @PreAuthorize(ActionPermissions.CAN_MANAGE_TEMPLATES)
    public ResponseEntity<Object> deleteTemplate(@PathVariable Long id) {
        logger.info("Deleting template with ID: {}", id);
        boolean deleted = templateService.deleteTemplate(id);
        if (deleted) {
            return new ResponseEntity<Object>("Template deleted successfully", HttpStatus.OK);
        } else {
            return new ResponseEntity<Object>("Template not found with ID: " + id, HttpStatus.NOT_FOUND);
        }
    }
    
    // 转换为DTO
    private TemplateDto convertToDto(Template template) {
        return new TemplateDto(
                template.getId(),
                template.getName(),
                template.getDescription(),
                template.getContent(),
                template.getType(),
                template.getIsDefault(),
                template.getVersionNo(),
                template.getStatus(),
                null,
                template.getCreatedAt(),
                template.getUpdatedAt()
        );
    }
    
    // 转换为实体
    private Template convertToEntity(TemplateDto templateDto) {
        Template template = new Template();
        template.setId(templateDto.getId());
        template.setName(templateDto.getName());
        template.setDescription(templateDto.getDescription());
        template.setContent(templateDto.getContent());
        template.setType(templateDto.getType());
        template.setIsDefault(templateDto.isDefault());
        template.setVersionNo(templateDto.getVersionNo());
        template.setStatus(templateDto.getStatus());
        return template;
    }
}
