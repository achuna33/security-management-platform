package com.audit.dto;

import lombok.Data;

import java.util.List;

@Data
public class ProjectDTO {
    private String name;
    private String description;
    private String status;
    private String owner;
}