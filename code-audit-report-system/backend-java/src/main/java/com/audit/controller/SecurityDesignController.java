package com.audit.controller;

import com.audit.model.SecurityDesign;
import com.audit.service.SecurityDesignService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Optional;

@RestController
@RequestMapping("/api/security-designs")
public class SecurityDesignController {
    private static final Logger logger = LoggerFactory.getLogger(SecurityDesignController.class);
    
    @Autowired
    private SecurityDesignService securityDesignService;
    
    // 获取所有安全设计
    @GetMapping
    public ResponseEntity<List<SecurityDesign>> getAllSecurityDesigns() {
        logger.info("Fetching all security designs");
        List<SecurityDesign> securityDesigns = securityDesignService.getAllSecurityDesigns();
        logger.info("Fetched {} security designs", securityDesigns.size());
        return new ResponseEntity<>(securityDesigns, HttpStatus.OK);
    }
    
    // 根据ID获取安全设计
    @GetMapping("/{id}")
    public ResponseEntity<Object> getSecurityDesignById(@PathVariable Long id) {
        logger.info("Fetching security design by ID: {}", id);
        return securityDesignService.getSecurityDesignById(id)
                .map(securityDesign -> new ResponseEntity<Object>(securityDesign, HttpStatus.OK))
                .orElse(new ResponseEntity<Object>("Security design not found", HttpStatus.NOT_FOUND));
    }
    
    // 创建安全设计
    @PostMapping
    public ResponseEntity<SecurityDesign> createSecurityDesign(@RequestBody SecurityDesign securityDesign) {
        logger.info("Creating new security design: {}", securityDesign.getName());
        try {
            SecurityDesign createdSecurityDesign = securityDesignService.createSecurityDesign(securityDesign);
            logger.info("Security design created successfully with ID: {}", createdSecurityDesign.getId());
            return new ResponseEntity<>(createdSecurityDesign, HttpStatus.CREATED);
        } catch (Exception e) {
            logger.error("Error creating security design: {}", e.getMessage());
            e.printStackTrace();
            return new ResponseEntity<>(HttpStatus.INTERNAL_SERVER_ERROR);
        }
    }
    
    // 更新安全设计
    @PutMapping("/{id}")
    public ResponseEntity<Object> updateSecurityDesign(@PathVariable Long id, @RequestBody SecurityDesign securityDesignDetails) {
        logger.info("Updating security design with ID: {}", id);
        try {
            SecurityDesign updatedSecurityDesign = securityDesignService.updateSecurityDesign(id, securityDesignDetails);
            return new ResponseEntity<Object>(updatedSecurityDesign, HttpStatus.OK);
        } catch (Exception e) {
            logger.error("Error updating security design: {}", e.getMessage());
            e.printStackTrace();
            return new ResponseEntity<>(HttpStatus.INTERNAL_SERVER_ERROR);
        }
    }
    
    // 删除安全设计
    @DeleteMapping("/{id}")
    public ResponseEntity<Object> deleteSecurityDesign(@PathVariable Long id) {
        logger.info("Deleting security design with ID: {}", id);
        Optional<SecurityDesign> securityDesign = securityDesignService.getSecurityDesignById(id);
        if (securityDesign.isPresent()) {
            securityDesignService.deleteSecurityDesign(id);
            logger.info("Security design deleted successfully with ID: {}", id);
            return new ResponseEntity<Object>("Security design deleted successfully", HttpStatus.OK);
        } else {
            logger.error("Security design not found with ID: {}", id);
            return new ResponseEntity<Object>("Security design not found with ID: " + id, HttpStatus.NOT_FOUND);
        }
    }
    
    // 根据一级分类获取安全设计
    @GetMapping("/first-category/{category}")
    public ResponseEntity<List<SecurityDesign>> getSecurityDesignsByFirstCategory(@PathVariable String category) {
        logger.info("Fetching security designs by first category: {}", category);
        List<SecurityDesign> securityDesigns = securityDesignService.getSecurityDesignsByFirstCategory(category);
        return new ResponseEntity<>(securityDesigns, HttpStatus.OK);
    }
    
    // 根据二级分类获取安全设计
    @GetMapping("/second-category/{category}")
    public ResponseEntity<List<SecurityDesign>> getSecurityDesignsBySecondCategory(@PathVariable String category) {
        logger.info("Fetching security designs by second category: {}", category);
        List<SecurityDesign> securityDesigns = securityDesignService.getSecurityDesignsBySecondCategory(category);
        return new ResponseEntity<>(securityDesigns, HttpStatus.OK);
    }
    
    // 根据多个二级分类获取安全设计
    @PostMapping("/by-subcategories")
    public ResponseEntity<List<SecurityDesign>> getSecurityDesignsBySubCategories(@RequestBody List<String> subCategories) {
        logger.info("Fetching security designs by sub categories: {}", subCategories);
        List<SecurityDesign> securityDesigns = securityDesignService.getSecurityDesignsBySubCategories(subCategories);
        return new ResponseEntity<>(securityDesigns, HttpStatus.OK);
    }
    
    // 获取所有一级分类
    @GetMapping("/categories/first")
    public ResponseEntity<List<String>> getAllFirstCategories() {
        logger.info("Fetching all first categories");
        List<String> firstCategories = securityDesignService.getAllFirstCategories();
        return new ResponseEntity<>(firstCategories, HttpStatus.OK);
    }
    
    // 根据一级分类获取二级分类
    @GetMapping("/categories/second/{firstCategory}")
    public ResponseEntity<List<String>> getSecondCategoriesByFirstCategory(@PathVariable String firstCategory) {
        logger.info("Fetching second categories by first category: {}", firstCategory);
        List<String> secondCategories = securityDesignService.getSecondCategoriesByFirstCategory(firstCategory);
        return new ResponseEntity<>(secondCategories, HttpStatus.OK);
    }
}