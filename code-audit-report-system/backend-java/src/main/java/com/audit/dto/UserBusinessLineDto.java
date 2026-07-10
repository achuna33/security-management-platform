package com.audit.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.List;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class UserBusinessLineDto {
    private List<String> businessLines;
    private List<String> effectiveBusinessLines;
}
