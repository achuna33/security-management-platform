package com.audit.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class DataClassificationKnowledgeDto {
    private Integer rowNumber;
    private String firstCategory;
    private String secondCategory;
    private String secondCategoryDefinition;
    private String thirdCategory;
    private String thirdCategoryDefinition;
    private String fourthCategory;
    private String content;
    private String securityLevel;
    private String remark;
}
