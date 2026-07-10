package com.audit.service.impl;

import com.audit.exception.ResourceNotFoundException;
import com.audit.model.SecurityDesign;
import com.audit.repository.SecurityDesignRepository;
import com.audit.service.SecurityDesignService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

@Service
public class SecurityDesignServiceImpl implements SecurityDesignService {
    private static final Logger logger = LoggerFactory.getLogger(SecurityDesignServiceImpl.class);
    
    @Autowired
    private SecurityDesignRepository securityDesignRepository;
    
    @Override
    public List<SecurityDesign> getAllSecurityDesigns() {
        logger.info("Fetching all security designs");
        return securityDesignRepository.findAll();
    }
    
    @Override
    public Optional<SecurityDesign> getSecurityDesignById(Long id) {
        logger.info("Fetching security design by ID: {}", id);
        return securityDesignRepository.findById(id);
    }
    
    @Override
    public SecurityDesign createSecurityDesign(SecurityDesign securityDesign) {
        logger.info("Creating new security design: {}", securityDesign.getName());
        return securityDesignRepository.save(securityDesign);
    }
    
    @Override
    public SecurityDesign updateSecurityDesign(Long id, SecurityDesign securityDesignDetails) {
        Optional<SecurityDesign> optionalSecurityDesign = securityDesignRepository.findById(id);
        
        if (optionalSecurityDesign.isPresent()) {
            SecurityDesign securityDesign = optionalSecurityDesign.get();
            securityDesign.setFirstCategory(securityDesignDetails.getFirstCategory());
            securityDesign.setSecondCategory(securityDesignDetails.getSecondCategory());
            securityDesign.setName(securityDesignDetails.getName());
            securityDesign.setRequirementDescription(securityDesignDetails.getRequirementDescription());
            securityDesign.setScenarioDescription(securityDesignDetails.getScenarioDescription());
            securityDesign.setDesignSolution(securityDesignDetails.getDesignSolution());
            securityDesign.setTestSolution(securityDesignDetails.getTestSolution());
            securityDesign.setTestType(securityDesignDetails.getTestType());
            return securityDesignRepository.save(securityDesign);
        } else {
            throw new ResourceNotFoundException("Security design not found with ID: " + id);
        }
    }
    
    @Override
    public void deleteSecurityDesign(Long id) {
        logger.info("Deleting security design with ID: {}", id);
        securityDesignRepository.deleteById(id);
    }
    
    @Override
    public List<SecurityDesign> getSecurityDesignsByFirstCategory(String firstCategory) {
        logger.info("Fetching security designs by first category: {}", firstCategory);
        return securityDesignRepository.findByFirstCategory(firstCategory);
    }
    
    @Override
    public List<SecurityDesign> getSecurityDesignsBySecondCategory(String secondCategory) {
        logger.info("Fetching security designs by second category: {}", secondCategory);
        return securityDesignRepository.findBySecondCategory(secondCategory);
    }
    
    @Override
    public List<SecurityDesign> getSecurityDesignsBySubCategories(List<String> subCategories) {
        logger.info("Fetching security designs by sub categories: {}", subCategories);
        return securityDesignRepository.findBySecondCategoryIn(subCategories);
    }
    
    @Override
    public List<String> getAllFirstCategories() {
        logger.info("Fetching all first categories");
        List<SecurityDesign> securityDesigns = securityDesignRepository.findAll();
        Set<String> firstCategories = securityDesigns.stream()
                .map(SecurityDesign::getFirstCategory)
                .collect(Collectors.toSet());
        return firstCategories.stream().collect(Collectors.toList());
    }
    
    @Override
    public List<String> getSecondCategoriesByFirstCategory(String firstCategory) {
        logger.info("Fetching second categories by first category: {}", firstCategory);
        List<SecurityDesign> securityDesigns = securityDesignRepository.findByFirstCategory(firstCategory);
        Set<String> secondCategories = securityDesigns.stream()
                .map(SecurityDesign::getSecondCategory)
                .collect(Collectors.toSet());
        return secondCategories.stream().collect(Collectors.toList());
    }
}