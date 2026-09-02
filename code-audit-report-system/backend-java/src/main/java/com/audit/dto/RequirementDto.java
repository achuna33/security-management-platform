package com.audit.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class RequirementDto {
    private Long id;
    private String name;
    private Long projectId;
    private Long systemId;
    private String status;
    private Long reviewerId;
    private String reviewNotes;
}