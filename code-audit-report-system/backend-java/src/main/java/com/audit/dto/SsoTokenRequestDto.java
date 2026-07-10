package com.audit.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class SsoTokenRequestDto {
    /** JWT issued by AICodeaudit (SAST host system) */
    private String hostToken;
}
