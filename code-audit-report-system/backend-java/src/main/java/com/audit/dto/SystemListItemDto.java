package com.audit.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.Date;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class SystemListItemDto {
    private Long id;
    private String systemName;
    private String systemAbbreviation;
    private String systemOwner;
    private String businessLine;
    private Long businessLineId;
    private String repositoryUrl;
    private String testInfo;
    private Boolean internetFacing;
    private Date createdAt;
    private Date updatedAt;
    private long activeVulnCount;
    private long pendingRequirementCount;
}
