package com.audit.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.Date;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class TemplateDto {
    private Long id;
    private String name;
    private String description;
    private String content;
    private String type;
    private boolean isDefault;
    private Integer versionNo;
    private String status;
    private String previewHtml;
    private Date createdAt;
    private Date updatedAt;
}
