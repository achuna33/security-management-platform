package com.audit.dto;

import lombok.Data;

@Data
public class ProjectDTO {
    private String name;
    private String description;
    private String status;
    private String owner;
    private Long systemId;
}
