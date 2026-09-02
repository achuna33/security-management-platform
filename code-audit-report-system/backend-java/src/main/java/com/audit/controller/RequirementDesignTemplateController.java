package com.audit.controller;

import com.audit.dto.RequirementDesignTemplateDto;
import com.audit.dto.RequirementDesignTemplateImportResultDto;
import com.audit.model.RequirementDesignTemplate;
import com.audit.model.SecurityDesign;
import com.audit.service.RequirementDesignTemplateImportExportService;
import com.audit.service.RequirementDesignTemplateService;
import com.audit.service.SecurityDesignService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api/requirement-design-templates")
public class RequirementDesignTemplateController {
    private static final Logger logger = LoggerFactory.getLogger(RequirementDesignTemplateController.class);
    
    @Autowired
    private RequirementDesignTemplateService requirementDesignTemplateService;
    
    @Autowired
    private SecurityDesignService securityDesignService;

    @Autowired
    private RequirementDesignTemplateImportExportService importExportService;
    
    // 获取所有需求设计模板 - 现在查询security_designs表并转换为前端期望的格式
    @GetMapping
    public ResponseEntity<List<RequirementDesignTemplateDto>> getAllTemplates() {
        logger.info("获取所有需求设计模板");
        List<SecurityDesign> securityDesigns = securityDesignService.getAllSecurityDesigns();
        // 将SecurityDesign转换为RequirementDesignTemplateDto
        List<RequirementDesignTemplateDto> templates = securityDesigns.stream().map(securityDesign -> {
            RequirementDesignTemplateDto template = new RequirementDesignTemplateDto();
            template.setId(securityDesign.getId());
            // 映射字段，确保与前端接口匹配
            template.setCategory(securityDesign.getFirstCategory());
            template.setSubCategory(securityDesign.getSecondCategory());
            template.setDetails(securityDesign.getRequirementDescription());
            template.setSecurityDesign(securityDesign.getName());
            // 设置其他前端期望但后端没有的字段为默认值
            template.setProjectType("默认");
            template.setAccessType("默认");
            template.setClientType("默认");
            template.setApplicationFunction("默认");
            template.setSecurityLevel("默认");
            return template;
        }).collect(Collectors.toList());
        return ResponseEntity.ok(templates);
    }

    @GetMapping("/export")
    public ResponseEntity<byte[]> exportTemplates() {
        logger.info("Exporting requirement design templates");
        try {
            byte[] bytes = importExportService.exportXlsx();
            HttpHeaders headers = new HttpHeaders();
            headers.setContentType(MediaType.parseMediaType("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"));
            headers.setContentDisposition(ContentDisposition.attachment()
                    .filename("requirement_design_templates.xlsx", StandardCharsets.UTF_8)
                    .build());
            return new ResponseEntity<>(bytes, headers, HttpStatus.OK);
        } catch (IOException e) {
            logger.error("Export requirement design templates failed: {}", e.getMessage(), e);
            return new ResponseEntity<>(HttpStatus.INTERNAL_SERVER_ERROR);
        }
    }

    @PostMapping("/import")
    public ResponseEntity<Object> importTemplates(@RequestParam("file") MultipartFile file) {
        logger.info("Importing requirement design templates from file: {}", file == null ? null : file.getOriginalFilename());
        try {
            RequirementDesignTemplateImportResultDto result = importExportService.importXlsx(file);
            return ResponseEntity.ok(result);
        } catch (IllegalArgumentException e) {
            logger.warn("Import requirement design templates rejected: {}", e.getMessage());
            return new ResponseEntity<Object>(e.getMessage(), HttpStatus.BAD_REQUEST);
        } catch (IOException e) {
            logger.error("Import requirement design templates failed: {}", e.getMessage(), e);
            return new ResponseEntity<Object>("读取导入文件失败，请确认文件格式为 Excel", HttpStatus.BAD_REQUEST);
        }
    }
    
    // 根据ID获取需求设计模板
    @GetMapping("/{id}")
    public ResponseEntity<Object> getTemplateById(@PathVariable Long id) {
        logger.info("Fetching requirement design template by ID: {}", id);
        return requirementDesignTemplateService.getTemplateById(id)
                .map(template -> new ResponseEntity<Object>(convertToDto(template), HttpStatus.OK))
                .orElse(new ResponseEntity<Object>("Requirement design template not found", HttpStatus.NOT_FOUND));
    }
    
    // 根据类别获取需求设计模板
    @GetMapping("/category/{category}")
    public ResponseEntity<List<RequirementDesignTemplateDto>> getTemplatesByCategory(@PathVariable String category) {
        logger.info("Fetching requirement design templates by category: {}", category);
        List<RequirementDesignTemplateDto> templates = requirementDesignTemplateService.getTemplatesByCategory(category).stream()
                .map(this::convertToDto)
                .collect(Collectors.toList());
        logger.info("Fetched {} requirement design templates with category: {}", templates.size(), category);
        return new ResponseEntity<>(templates, HttpStatus.OK);
    }
    
    // 根据子类获取需求设计模板
    @GetMapping("/subcategory/{subCategory}")
    public ResponseEntity<List<RequirementDesignTemplateDto>> getTemplatesBySubCategory(@PathVariable String subCategory) {
        logger.info("Fetching requirement design templates by subCategory: {}", subCategory);
        List<RequirementDesignTemplateDto> templates = requirementDesignTemplateService.getTemplatesBySubCategory(subCategory).stream()
                .map(this::convertToDto)
                .collect(Collectors.toList());
        logger.info("Fetched {} requirement design templates with subCategory: {}", templates.size(), subCategory);
        return new ResponseEntity<>(templates, HttpStatus.OK);
    }
    
    // 根据项目类型获取需求设计模板
    @GetMapping("/projecttype/{projectType}")
    public ResponseEntity<List<RequirementDesignTemplateDto>> getTemplatesByProjectType(@PathVariable String projectType) {
        logger.info("Fetching requirement design templates by projectType: {}", projectType);
        List<RequirementDesignTemplateDto> templates = requirementDesignTemplateService.getTemplatesByProjectType(projectType).stream()
                .map(this::convertToDto)
                .collect(Collectors.toList());
        logger.info("Fetched {} requirement design templates with projectType: {}", templates.size(), projectType);
        return new ResponseEntity<>(templates, HttpStatus.OK);
    }
    
    // 根据安全等级获取需求设计模板
    @GetMapping("/securitylevel/{securityLevel}")
    public ResponseEntity<List<RequirementDesignTemplateDto>> getTemplatesBySecurityLevel(@PathVariable String securityLevel) {
        logger.info("Fetching requirement design templates by securityLevel: {}", securityLevel);
        List<RequirementDesignTemplateDto> templates = requirementDesignTemplateService.getTemplatesBySecurityLevel(securityLevel).stream()
                .map(this::convertToDto)
                .collect(Collectors.toList());
        logger.info("Fetched {} requirement design templates with securityLevel: {}", templates.size(), securityLevel);
        return new ResponseEntity<>(templates, HttpStatus.OK);
    }
    
    // 根据类别和子类获取需求设计模板
    @GetMapping("/{category}/{subCategory}")
    public ResponseEntity<List<RequirementDesignTemplateDto>> getTemplatesByCategoryAndSubCategory(
            @PathVariable String category, @PathVariable String subCategory) {
        logger.info("Fetching requirement design templates by category: {} and subCategory: {}", category, subCategory);
        List<RequirementDesignTemplateDto> templates = requirementDesignTemplateService.getTemplatesByCategoryAndSubCategory(category, subCategory).stream()
                .map(this::convertToDto)
                .collect(Collectors.toList());
        logger.info("Fetched {} requirement design templates with category: {} and subCategory: {}", templates.size(), category, subCategory);
        return new ResponseEntity<>(templates, HttpStatus.OK);
    }
    
    // 创建需求设计模板
    @PostMapping
    public ResponseEntity<RequirementDesignTemplateDto> createTemplate(@RequestBody RequirementDesignTemplateDto templateDto) {
        logger.info("Creating new requirement design template: {}", templateDto.getCategory() + "/" + templateDto.getSubCategory());
        RequirementDesignTemplate template = convertToEntity(templateDto);
        RequirementDesignTemplate createdTemplate = requirementDesignTemplateService.createTemplate(template);
        return new ResponseEntity<>(convertToDto(createdTemplate), HttpStatus.CREATED);
    }
    
    // 更新需求设计模板
    @PutMapping("/{id}")
    public ResponseEntity<Object> updateTemplate(@PathVariable Long id, @RequestBody RequirementDesignTemplateDto templateDto) {
        logger.info("Updating requirement design template with ID: {}", id);
        RequirementDesignTemplate templateDetails = convertToEntity(templateDto);
        return requirementDesignTemplateService.updateTemplate(id, templateDetails)
                .map(template -> new ResponseEntity<Object>(convertToDto(template), HttpStatus.OK))
                .orElse(new ResponseEntity<Object>("Requirement design template not found with ID: " + id, HttpStatus.NOT_FOUND));
    }
    
    // 删除需求设计模板
    @DeleteMapping("/{id}")
    public ResponseEntity<Object> deleteTemplate(@PathVariable Long id) {
        logger.info("Deleting requirement design template with ID: {}", id);
        boolean deleted = requirementDesignTemplateService.deleteTemplate(id);
        if (deleted) {
            return new ResponseEntity<Object>("Requirement design template deleted successfully", HttpStatus.OK);
        } else {
            return new ResponseEntity<Object>("Requirement design template not found with ID: " + id, HttpStatus.NOT_FOUND);
        }
    }
    
    // 转换为DTO
    private RequirementDesignTemplateDto convertToDto(RequirementDesignTemplate template) {
        return new RequirementDesignTemplateDto(
                template.getId(),
                template.getCategory(),
                template.getSubCategory(),
                template.getDetails(),
                template.getProjectType(),
                template.getAccessType(),
                template.getClientType(),
                template.getApplicationFunction(),
                template.getSecurityLevel(),
                template.getSecurityDesign(),
                template.getCreatedAt(),
                template.getUpdatedAt()
        );
    }
    
    // 转换为实体
    private RequirementDesignTemplate convertToEntity(RequirementDesignTemplateDto templateDto) {
        RequirementDesignTemplate template = new RequirementDesignTemplate();
        template.setId(templateDto.getId());
        template.setCategory(templateDto.getCategory());
        template.setSubCategory(templateDto.getSubCategory());
        template.setDetails(templateDto.getDetails());
        template.setProjectType(templateDto.getProjectType());
        template.setAccessType(templateDto.getAccessType());
        template.setClientType(templateDto.getClientType());
        template.setApplicationFunction(templateDto.getApplicationFunction());
        template.setSecurityLevel(templateDto.getSecurityLevel());
        template.setSecurityDesign(templateDto.getSecurityDesign());
        return template;
    }
}
