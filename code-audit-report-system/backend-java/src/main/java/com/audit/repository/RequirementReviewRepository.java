package com.audit.repository;

import com.audit.model.RequirementReview;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface RequirementReviewRepository extends JpaRepository<RequirementReview, Long> {
    // 根据需求ID查询评审记录
    List<RequirementReview> findByRequirementId(Long requirementId);
    
    // 根据系统ID查询评审记录
    List<RequirementReview> findBySystemId(Long systemId);

    // 根据项目ID查询评审记录
    List<RequirementReview> findByProjectId(Long projectId);
    
    // 根据评审状态查询评审记录
    List<RequirementReview> findByReviewStatus(String reviewStatus);
}