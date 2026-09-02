package com.audit.passwordaudit.dto;

import lombok.Data;

@Data
public class WeakPasswordDictionaryStatsDto {
    private long builtinCount;
    private long customCount;
    private long totalCount;
}
