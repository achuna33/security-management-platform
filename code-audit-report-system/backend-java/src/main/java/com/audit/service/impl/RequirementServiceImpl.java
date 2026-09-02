package com.audit.service.impl;

import com.audit.exception.ResourceNotFoundException;
import com.audit.model.Requirement;
import com.audit.repository.RequirementRepository;
import com.audit.model.User;
import com.audit.service.BusinessLineAccessService;
import com.audit.service.RequirementService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.springframework.data.jpa.domain.Specification;

@Service
public class RequirementServiceImpl implements RequirementService {
    private static final Logger logger = LoggerFactory.getLogger(RequirementServiceImpl.class);
    
    @Autowired
    private RequirementRepository requirementRepository;

    @Autowired
    private BusinessLineAccessService businessLineAccessService;
    
    @Override
    public List<Requirement> getAllRequirements() {
        logger.info("Fetching all requirements");
        return requirementRepository.findAll();
    }
    
    @Override
    public Optional<Requirement> getRequirementById(Long id) {
        logger.info("Fetching requirement by ID: {}", id);
        return requirementRepository.findById(id);
    }
    
    @Override
    public Requirement createRequirement(Requirement requirement) {
        logger.info("Creating new requirement: {}", requirement.getName());
        return requirementRepository.save(requirement);
    }
    
    @Override
    public Requirement updateRequirement(Long id, Requirement requirementDetails) {
        Optional<Requirement> optionalRequirement = requirementRepository.findById(id);
        
        if (optionalRequirement.isPresent()) {
            Requirement requirement = optionalRequirement.get();
            requirement.setName(requirementDetails.getName());
            requirement.setProject(requirementDetails.getProject());
            requirement.setSystem(requirementDetails.getSystem());
            requirement.setStatus(requirementDetails.getStatus());
            requirement.setReviewer(requirementDetails.getReviewer());
            requirement.setReviewNotes(requirementDetails.getReviewNotes());
            if (requirementDetails.getResult() != null) {
                requirement.setResult(requirementDetails.getResult());
            }
            return requirementRepository.save(requirement);
        } else {
            throw new ResourceNotFoundException("Requirement not found with ID: " + id);
        }
    }
    
    @Override
    public void deleteRequirement(Long id) {
        logger.info("Deleting requirement with ID: {}", id);
        requirementRepository.deleteById(id);
    }
    
    @Override
    public List<Requirement> getAllRequirementsForUser(User user) {
        return businessLineAccessService.filterRequirements(user, getAllRequirements());
    }

    @Override
    public List<Requirement> searchRequirementsForUser(User user, String businessLine, String systemName, String status, String result) {
        List<Requirement> results = searchRequirements(businessLine, systemName, status, result);
        return businessLineAccessService.filterRequirements(user, results);
    }

    @Override
    public void assertRequirementAccessible(User user, Long requirementId) {
        Requirement requirement = getRequirementById(requirementId)
                .orElseThrow(() -> new ResourceNotFoundException("Requirement not found with ID: " + requirementId));
        businessLineAccessService.assertRequirementAccessible(user, requirement);
    }

    @Override
    public List<Requirement> searchRequirements(String businessLine, String systemName, String status, String result) {
        logger.info("Searching requirements by businessLine: {}, systemName: {}, status: {}, and result: {}", businessLine, systemName, status, result);
        
        Specification<Requirement> spec = Specification.where(null);
        
        if (businessLine != null && !businessLine.isEmpty()) {
            spec = spec.and((root, query, criteriaBuilder) -> 
                criteriaBuilder.equal(root.get("system").get("businessLine"), businessLine)
            );
        }
        
        if (systemName != null && !systemName.isEmpty()) {
            spec = spec.and((root, query, criteriaBuilder) -> 
                criteriaBuilder.like(criteriaBuilder.lower(root.get("system").get("systemName")), "%" + systemName.toLowerCase() + "%")
            );
        }
        
        if (status != null && !status.isEmpty()) {
            spec = spec.and((root, query, criteriaBuilder) -> 
                criteriaBuilder.equal(root.get("status"), status)
            );
        }
        
        if (result != null && !result.isEmpty()) {
            spec = spec.and((root, query, criteriaBuilder) -> 
                criteriaBuilder.equal(root.get("result"), result)
            );
        }
        
        return requirementRepository.findAll(spec);
    }
    
    @Override
    public List<Requirement> searchByBusinessLine(String businessLine) {
        logger.info("Searching requirements by businessLine: {}", businessLine);
        return requirementRepository.findByBusinessLine(businessLine);
    }
    
    @Override
    public List<Requirement> searchBySystemName(String systemName) {
        logger.info("Searching requirements by systemName: {}", systemName);
        return requirementRepository.findBySystemName(systemName);
    }
}