package com.audit.controller;

import com.audit.dto.RequirementReviewDto;
import com.audit.model.Project;
import com.audit.model.Requirement;
import com.audit.model.RequirementDesignTemplate;
import com.audit.model.RequirementReview;
import com.audit.model.SecurityDesign;
import com.audit.model.System;
import com.audit.model.User;
import com.audit.service.ProjectService;
import com.audit.service.RequirementDesignTemplateService;
import com.audit.service.RequirementReviewService;
import com.audit.service.RequirementService;
import com.audit.service.SecurityAuditTaskService;
import com.audit.service.SecurityDesignService;
import com.audit.service.SystemService;
import com.audit.util.SecurityUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api/requirement-reviews")
public class RequirementReviewController {
    private static final Logger logger = LoggerFactory.getLogger(RequirementReviewController.class);
    
    @Autowired
    private RequirementReviewService requirementReviewService;
    
    @Autowired
    private ProjectService projectService;
    
    @Autowired
    private SystemService systemService;
    
    @Autowired
    private RequirementService requirementService;
    
    @Autowired
    private RequirementDesignTemplateService requirementDesignTemplateService;
    
    @Autowired
    private SecurityDesignService securityDesignService;

    @Autowired
    private SecurityAuditTaskService securityAuditTaskService;

    // 保存或更新需求评审信息
    @PostMapping
    public ResponseEntity<RequirementReviewDto> saveRequirementReview(@RequestBody RequirementReviewDto requirementReviewDto) {
        logger.info("Saving requirement review for requirement ID: {}", requirementReviewDto.getRequirementId());
        try {
            User user = SecurityUtils.getCurrentUser();
            requirementService.assertRequirementAccessible(user, requirementReviewDto.getRequirementId());
            RequirementReview requirementReview = convertToEntity(requirementReviewDto);
            RequirementReview savedReview = requirementReviewService.saveRequirementReview(requirementReview);
            RequirementReviewDto savedReviewDto = convertToDto(savedReview);
            
            // 如果评审状态为已完成，更新对应需求的状态，并在涉及安全测试时创建审计任务
            if ("completed".equals(savedReview.getReviewStatus())) {
                Optional<Requirement> requirement = requirementService.getRequirementById(savedReview.getRequirementId());
                if (requirement.isPresent()) {
                    Requirement requirementToUpdate = requirement.get();
                    requirementToUpdate.setStatus("completed");
                    
                    requirementToUpdate.setResult(determineResultFromComments(savedReview.getReviewComments()));
                    
                    requirementService.updateRequirement(requirementToUpdate.getId(), requirementToUpdate);
                    logger.info("Updated requirement ID: {} status to completed, result: {}",
                            requirementToUpdate.getId(), requirementToUpdate.getResult());

                    securityAuditTaskService.createFromCompletedReview(
                            requirementToUpdate, savedReview, user);
                }
            }
            
            return new ResponseEntity<>(savedReviewDto, HttpStatus.CREATED);
        } catch (Exception e) {
            logger.error("Error saving requirement review: {}", e.getMessage());
            e.printStackTrace();
            return new ResponseEntity<>(HttpStatus.INTERNAL_SERVER_ERROR);
        }
    }

    // 获取所有需求评审记录
    @GetMapping
    public ResponseEntity<List<RequirementReviewDto>> getAllRequirementReviews() {
        User user = SecurityUtils.getCurrentUser();
        logger.info("Fetching requirement reviews for user: {}", user.getUsername());
        List<RequirementReviewDto> reviews = requirementReviewService.getAllRequirementReviews().stream()
                .filter(review -> {
                    try {
                        requirementService.assertRequirementAccessible(user, review.getRequirementId());
                        return true;
                    } catch (Exception e) {
                        return false;
                    }
                })
                .map(this::convertToDto)
                .collect(Collectors.toList());
        return new ResponseEntity<>(reviews, HttpStatus.OK);
    }

    // 根据ID获取需求评审记录
    @GetMapping("/{id}")
    public ResponseEntity<Object> getRequirementReviewById(@PathVariable Long id) {
        logger.info("Fetching requirement review by ID: {}", id);
        return requirementReviewService.getRequirementReviewById(id)
                .map(review -> new ResponseEntity<Object>(convertToDto(review), HttpStatus.OK))
                .orElse(new ResponseEntity<Object>("Requirement review not found", HttpStatus.NOT_FOUND));
    }

    // 根据需求ID获取需求评审记录
    @GetMapping("/requirement/{requirementId}")
    public ResponseEntity<Object> getRequirementReviewByRequirementId(@PathVariable Long requirementId) {
        User user = SecurityUtils.getCurrentUser();
        requirementService.assertRequirementAccessible(user, requirementId);
        logger.info("Fetching requirement reviews by requirement ID: {}", requirementId);
        List<RequirementReview> reviews = requirementReviewService.getRequirementReviewsByRequirementId(requirementId);
        if (reviews.isEmpty()) {
            return new ResponseEntity<Object>("No requirement reviews found for this requirement", HttpStatus.NOT_FOUND);
        }
        List<RequirementReviewDto> reviewDtos = reviews.stream()
                .map(this::convertToDto)
                .collect(Collectors.toList());
        return new ResponseEntity<Object>(reviewDtos, HttpStatus.OK);
    }

    // 更新评审状态为已完成
    @PutMapping("/complete/{requirementId}")
    public ResponseEntity<Object> completeReview(@PathVariable Long requirementId) {
        User user = SecurityUtils.getCurrentUser();
        requirementService.assertRequirementAccessible(user, requirementId);
        logger.info("Completing requirement reviews for requirement ID: {}", requirementId);
        List<RequirementReview> completedReviews = requirementReviewService.completeReview(requirementId);
        if (completedReviews.isEmpty()) {
            return new ResponseEntity<Object>("No requirement reviews found for this requirement", HttpStatus.NOT_FOUND);
        }
        
        // 更新对应需求的状态为已完成，并设置评审结果（与 POST 保存路径一致）
        Optional<Requirement> requirement = requirementService.getRequirementById(requirementId);
        if (requirement.isPresent()) {
            Requirement requirementToUpdate = requirement.get();
            requirementToUpdate.setStatus("completed");
            RequirementReview completedReview = completedReviews.get(0);
            String reviewComments = completedReview.getReviewComments();
            requirementToUpdate.setResult(determineResultFromComments(reviewComments));
            requirementService.updateRequirement(requirementToUpdate.getId(), requirementToUpdate);
            logger.info("Updated requirement ID: {} status to completed, result: {}",
                    requirementToUpdate.getId(), requirementToUpdate.getResult());

            securityAuditTaskService.createFromCompletedReview(
                    requirementToUpdate, completedReview, user);
        }
        
        List<RequirementReviewDto> reviewDtos = completedReviews.stream()
                .map(this::convertToDto)
                .collect(Collectors.toList());
        return new ResponseEntity<Object>(reviewDtos, HttpStatus.OK);
    }

    // 删除需求评审记录
    @DeleteMapping("/{id}")
    public ResponseEntity<Object> deleteRequirementReview(@PathVariable Long id) {
        logger.info("Deleting requirement review with ID: {}", id);
        boolean deleted = requirementReviewService.deleteRequirementReview(id);
        if (deleted) {
            return new ResponseEntity<Object>("Requirement review deleted successfully", HttpStatus.OK);
        } else {
            return new ResponseEntity<Object>("Requirement review not found with ID: " + id, HttpStatus.NOT_FOUND);
        }
    }

    private String determineResultFromComments(String reviewComments) {
        if (reviewComments != null && reviewComments.contains("经评估不涉及安全需求")) {
            return "不涉及安全需求";
        }
        return "涉及安全需求";
    }

    // 转换为DTO
    private RequirementReviewDto convertToDto(RequirementReview review) {
        RequirementReviewDto dto = new RequirementReviewDto();
        dto.setId(review.getId());
        dto.setRequirementId(review.getRequirementId());
        if (review.getProject() != null) {
            dto.setProjectId(review.getProject().getId());
        }
        if (review.getSystem() != null) {
            dto.setSystemId(review.getSystem().getId());
        }
        dto.setSelectedItems(review.getSelectedItems());
        dto.setSelectedSubcategories(review.getSelectedSubcategories());
        dto.setReviewStatus(review.getReviewStatus());
        dto.setReviewComments(review.getReviewComments());
        dto.setCreatedAt(review.getCreatedAt());
        dto.setUpdatedAt(review.getUpdatedAt());
        return dto;
    }

    // 转换为实体
    private RequirementReview convertToEntity(RequirementReviewDto dto) {
        RequirementReview review = new RequirementReview();
        review.setId(dto.getId());
        review.setRequirementId(dto.getRequirementId());
        
        // 设置项目
        if (dto.getProjectId() != null) {
            Optional<Project> project = projectService.getProjectById(dto.getProjectId());
            project.ifPresent(review::setProject);
        }
        
        // 设置系统
        if (dto.getSystemId() != null) {
            Optional<System> system = systemService.getSystemById(dto.getSystemId());
            system.ifPresent(review::setSystem);
        }
        
        review.setSelectedItems(dto.getSelectedItems());
        review.setSelectedSubcategories(dto.getSelectedSubcategories());
        review.setReviewStatus(dto.getReviewStatus());
        review.setReviewComments(dto.getReviewComments());
        return review;
    }
    
    // 根据子类查询对应的安全设计
    @PostMapping("/security-design/batch")
    public ResponseEntity<Object> getSecurityDesignBySubCategories(@RequestBody List<String> subCategories) {
        logger.info("Fetching security designs by subCategories: {}", subCategories);
        try {
            if (subCategories == null || subCategories.isEmpty()) {
                return new ResponseEntity<Object>("No subCategories provided", HttpStatus.BAD_REQUEST);
            }
            
            List<Map<String, Object>> securityDesigns = new ArrayList<>();
            for (String subCategory : subCategories) {
                List<SecurityDesign> designs = securityDesignService.getSecurityDesignsBySecondCategory(subCategory);
                if (!designs.isEmpty()) {
                    // 提取所有匹配的安全设计，包含类别、子类和安全设计内容
                    for (SecurityDesign design : designs) {
                        Map<String, Object> designMap = new HashMap<>();
                        designMap.put("category", design.getFirstCategory());
                        designMap.put("subCategory", design.getSecondCategory());
                        designMap.put("securityDesign", design.getDesignSolution());
                        securityDesigns.add(designMap);
                    }
                }
            }
            
            if (securityDesigns.isEmpty()) {
                return new ResponseEntity<Object>("No security designs found for the provided subCategories", HttpStatus.NOT_FOUND);
            }
            
            return new ResponseEntity<Object>(securityDesigns, HttpStatus.OK);
        } catch (Exception e) {
            logger.error("Error fetching security designs: {}", e.getMessage());
            e.printStackTrace();
            return new ResponseEntity<>(HttpStatus.INTERNAL_SERVER_ERROR);
        }
    }
    
    // 生成评审结论
    @PostMapping("/generate-conclusion")
    public ResponseEntity<Object> generateReviewConclusion(@RequestBody Map<String, Object> requestBody) {
        logger.info("Generating review conclusion for request: {}", requestBody);
        try {
            Long requirementId = ((Number) requestBody.get("requirementId")).longValue();
            List<Number> selectedItems = (List<Number>) requestBody.get("selectedItems");
            
            if (requirementId == null || selectedItems == null || selectedItems.isEmpty()) {
                return new ResponseEntity<Object>("Invalid request parameters", HttpStatus.BAD_REQUEST);
            }
            
            // 根据选中的安全设计ID获取对应的安全设计信息
            List<Long> designIds = selectedItems.stream()
                    .map(Number::longValue)
                    .collect(Collectors.toList());
            
            logger.info("Selected design IDs: {}", designIds);
            
            List<SecurityDesign> selectedDesigns = new ArrayList<>();
            for (Long designId : designIds) {
                logger.info("Fetching security design with ID: {}", designId);
                Optional<SecurityDesign> design = securityDesignService.getSecurityDesignById(designId);
                if (design.isPresent()) {
                    logger.info("Found security design: {} (ID: {})\n", design.get().getSecondCategory(), design.get().getId());
                    selectedDesigns.add(design.get());
                } else {
                    logger.info("Security design with ID: {} not found", designId);
                }
            }
            
            // 获取所有可用安全设计以调试
            List<SecurityDesign> allDesigns = securityDesignService.getAllSecurityDesigns();
            logger.info("All available security designs count: {}, IDs: {}", 
                allDesigns.size(), 
                allDesigns.stream().map(SecurityDesign::getId).collect(Collectors.toList()));
            
            if (selectedDesigns.isEmpty()) {
                return new ResponseEntity<Object>("No valid security designs found for the selected items: " + designIds, HttpStatus.NOT_FOUND);
            }
            
            // 构建评审结论
            StringBuilder conclusion = new StringBuilder();

            // 按一级分类分组安全设计
            Map<String, List<SecurityDesign>> designsByCategory = selectedDesigns.stream()
                    .collect(Collectors.groupingBy(SecurityDesign::getFirstCategory));

            conclusion.append("经分析，本版本涉及的业务场景及主要威胁如下：\n\n");

            for (SecurityDesign design : selectedDesigns) {
                if(design.getScenarioDescription().contains("【漏洞】")){
                    conclusion.append("- " + design.getName() + ": " + design.getScenarioDescription() + "\n");
                }

            }
            // 为每个类别生成结论
            for (Map.Entry<String, List<SecurityDesign>> entry : designsByCategory.entrySet()) {
                String category = entry.getKey();
                List<SecurityDesign> designs = entry.getValue();
                
                conclusion.append("## " + "安全需求如下：" + "\n\n");
                
                for (SecurityDesign design : designs) {

                    //conclusion.append("### " + design.getSecondCategory() + "\n\n");
                    conclusion.append("**名称：** " + design.getName() + "\n\n");
                    String RequirementDescription = design.getRequirementDescription();
                    String DesignSolution = design.getDesignSolution();
                    RequirementDescription = RequirementDescription.replace("●","\n\n●");
                    DesignSolution = DesignSolution.replace("●","\n\n●");
                    conclusion.append("**需求描述：** " + RequirementDescription + "\n\n");
                    //conclusion.append("**场景描述：** " + design.getScenarioDescription() + "\n\n");
                    conclusion.append("**安全设计建议：**\n" + DesignSolution + "\n\n");
                    conclusion.append("**测试方案：**\n" +design.getTestType()+","+ design.getTestSolution() + "\n\n");
                }
            }

            
            return new ResponseEntity<Object>(conclusion.toString(), HttpStatus.OK);
        } catch (Exception e) {
            logger.error("Error generating review conclusion: {}", e.getMessage());
            e.printStackTrace();
            return new ResponseEntity<>("Error: " + e.getMessage(), HttpStatus.INTERNAL_SERVER_ERROR);
        }
    }
}