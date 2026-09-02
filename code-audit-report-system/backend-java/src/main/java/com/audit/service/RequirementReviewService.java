package com.audit.service;

import com.audit.model.RequirementReview;
import com.audit.repository.RequirementReviewRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Optional;

@Service
public class RequirementReviewService {
    private static final Logger logger = LoggerFactory.getLogger(RequirementReviewService.class);
    
    @Autowired
    private RequirementReviewRepository requirementReviewRepository;
    
    // 保存或更新需求评审记录 - 根据requirement_id判断插入或更新
    @Transactional
    public RequirementReview saveRequirementReview(RequirementReview requirementReview) {
        logger.info("Saving requirement review for requirement ID: {}", requirementReview.getRequirementId());
        try {
            // 如果前端传递了id且该id存在，则更新
            if (requirementReview.getId() != null) {
                Optional<RequirementReview> existingReview = requirementReviewRepository.findById(requirementReview.getId());
                if (existingReview.isPresent()) {
                    logger.info("Updating existing requirement review with ID: {}", requirementReview.getId());
                    requirementReview.setId(existingReview.get().getId());
                    requirementReview.setCreatedAt(existingReview.get().getCreatedAt());
                    return requirementReviewRepository.save(requirementReview);
                }
            }
            
            // 根据requirement_id查询是否已存在记录
            List<RequirementReview> existingReviews = requirementReviewRepository.findByRequirementId(requirementReview.getRequirementId());
            
            if (!existingReviews.isEmpty()) {
                // 已存在记录，更新第一条匹配的数据（因为requirement_id是唯一的，理论上只有一条）
                RequirementReview existingReview = existingReviews.get(0);
                logger.info("Found existing requirement review with requirement ID: {}, updating record ID: {}", 
                    requirementReview.getRequirementId(), existingReview.getId());
                
                // 更新现有记录的字段
                existingReview.setSelectedItems(requirementReview.getSelectedItems());
                existingReview.setSelectedSubcategories(requirementReview.getSelectedSubcategories());
                existingReview.setReviewStatus(requirementReview.getReviewStatus());
                existingReview.setReviewComments(requirementReview.getReviewComments());
                existingReview.setProject(requirementReview.getProject());
                existingReview.setSystem(requirementReview.getSystem());
                
                return requirementReviewRepository.save(existingReview);
            } else {
                // 不存在记录，创建新记录
                logger.info("No existing requirement review found for requirement ID: {}, creating new record", 
                    requirementReview.getRequirementId());
                requirementReview.setReviewStatus(requirementReview.getReviewStatus() != null ? requirementReview.getReviewStatus() : "in_progress");
                return requirementReviewRepository.save(requirementReview);
            }
        } catch (Exception e) {
            logger.error("Error saving requirement review: {}", e.getMessage());
            throw e;
        }
    }

    // 根据ID获取需求评审记录
    public Optional<RequirementReview> getRequirementReviewById(Long id) {
        logger.info("Fetching requirement review by ID: {}", id);
        return requirementReviewRepository.findById(id);
    }
    
    // 根据需求ID获取需求评审记录
    public List<RequirementReview> getRequirementReviewsByRequirementId(Long requirementId) {
        logger.info("Fetching requirement reviews by requirement ID: {}", requirementId);
        return requirementReviewRepository.findByRequirementId(requirementId);
    }

    // 获取所有需求评审记录
    public List<RequirementReview> getAllRequirementReviews() {
        logger.info("Fetching all requirement reviews");
        return requirementReviewRepository.findAll();
    }
    
    // 更新评审状态为已完成
    @Transactional
    public List<RequirementReview> completeReview(Long requirementId) {
        logger.info("Completing requirement reviews for requirement ID: {}", requirementId);
        List<RequirementReview> reviews = requirementReviewRepository.findByRequirementId(requirementId);
        reviews.forEach(review -> {
            review.setReviewStatus("completed");
            requirementReviewRepository.save(review);
        });
        return reviews;
    }

    // 删除需求评审记录
    public boolean deleteRequirementReview(Long id) {
        logger.info("Deleting requirement review with ID: {}", id);
        try {
            requirementReviewRepository.deleteById(id);
            return true;
        } catch (Exception e) {
            logger.error("Error deleting requirement review: {}", e.getMessage());
            return false;
        }
    }
}