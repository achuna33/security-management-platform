package com.audit.service;

import com.audit.exception.ResourceNotFoundException;
import com.audit.model.FrontendApplicationType;
import com.audit.model.FrontendSecurityDesign;
import com.audit.repository.FrontendSecurityDesignRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Service
public class FrontendSecurityDesignService {
    private final FrontendSecurityDesignRepository repository;

    public FrontendSecurityDesignService(FrontendSecurityDesignRepository repository) {
        this.repository = repository;
    }

    @Transactional(readOnly = true)
    public List<FrontendSecurityDesign> findAll() {
        return repository.findAllByOrderByApplicationTypeAscCategoryAscDesignPointAsc();
    }

    @Transactional(readOnly = true)
    public FrontendSecurityDesign findById(Long id) {
        return repository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("前端安全设计不存在：" + id));
    }

    @Transactional
    public FrontendSecurityDesign create(FrontendSecurityDesign design) {
        normalize(design);
        return repository.save(design);
    }

    @Transactional
    public FrontendSecurityDesign update(Long id, FrontendSecurityDesign details) {
        FrontendSecurityDesign design = findById(id);
        normalize(details);
        design.setApplicationType(details.getApplicationType());
        design.setCategory(details.getCategory());
        design.setDesignPoint(details.getDesignPoint());
        design.setDefinition(details.getDefinition());
        design.setDesignGoal(details.getDesignGoal());
        design.setDesignDetails(details.getDesignDetails());
        design.setImplementationSteps(details.getImplementationSteps());
        design.setImplementationMode(details.getImplementationMode());
        design.setGuideUpdatedAt(details.getGuideUpdatedAt());
        design.setRemarks(details.getRemarks());
        return repository.save(design);
    }

    @Transactional
    public void delete(Long id) {
        FrontendSecurityDesign design = findById(id);
        repository.delete(design);
    }

    @Transactional(readOnly = true)
    public List<FrontendSecurityDesign> findByApplicationType(
            FrontendApplicationType applicationType) {
        return repository.findByApplicationTypeOrderByCategoryAscDesignPointAsc(applicationType);
    }

    private void normalize(FrontendSecurityDesign design) {
        if (design.getCategory() != null) {
            design.setCategory(design.getCategory().trim());
        }
        if (design.getDesignPoint() != null) {
            design.setDesignPoint(design.getDesignPoint().trim());
        }
        design.setDefinition(trimToNull(design.getDefinition()));
        design.setDesignGoal(trimToNull(design.getDesignGoal()));
        design.setDesignDetails(trimToNull(design.getDesignDetails()));
        design.setImplementationSteps(trimToNull(design.getImplementationSteps()));
        design.setRemarks(trimToNull(design.getRemarks()));
    }

    private String trimToNull(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }
}
