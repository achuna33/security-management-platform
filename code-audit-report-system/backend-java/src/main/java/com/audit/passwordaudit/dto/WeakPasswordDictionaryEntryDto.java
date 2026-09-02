package com.audit.passwordaudit.dto;

import lombok.Data;

import java.util.Date;

@Data
public class WeakPasswordDictionaryEntryDto {
    private Long id;
    private String passwordValue;
    private String source;
    private String createdByName;
    private Date createdAt;
}
