package com.audit.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.Date;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class ProjectResponseDTO {
    private Long id;
    private String name;
    private String description;
    private String status;
    private Date createdAt;
    private Date updatedAt;
    private UserDto owner;
    private String ownerName;
    private Long systemId;
    private String systemName;
    private String systemAbbreviation;
}
