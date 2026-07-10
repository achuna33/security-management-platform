package com.audit.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.Date;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class PeriodRequirementItemDto {
    private Long id;
    private String name;
    private String systemName;
    private String businessLine;
    private String status;
    private String result;
    private String reviewerName;
    private Date createdAt;
    private String reviewNotes;
}
