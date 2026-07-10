package com.audit.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.Date;
import java.util.List;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class RequirementReviewDto {
    private Long id;
    private Long requirementId;
    private Long projectId;
    private Long systemId;
    private List<Integer> selectedItems; // 勾选的评审项ID列表
    private List<String> selectedSubcategories; // 勾选的子类别
    private String reviewStatus; // 评审状态：in_progress, completed
    private String reviewComments; // 评审意见/结论
    private Date createdAt;
    private Date updatedAt;
}