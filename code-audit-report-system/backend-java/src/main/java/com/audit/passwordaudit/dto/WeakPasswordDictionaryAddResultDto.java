package com.audit.passwordaudit.dto;

import lombok.Data;

@Data
public class WeakPasswordDictionaryAddResultDto {
    private int submittedCount;
    private int addedCount;
    private int skippedCount;
}
