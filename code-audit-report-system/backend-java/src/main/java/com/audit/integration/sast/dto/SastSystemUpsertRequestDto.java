package com.audit.integration.sast.dto;

import lombok.Data;

import java.util.ArrayList;
import java.util.List;

@Data
public class SastSystemUpsertRequestDto {
    private Long sastSystemId;
    private String systemName;
    private String systemAbbreviation;
    private String businessLineName;
    private String systemOwner;
    /** SAST project versions under this system (informational) */
    private List<String> versions = new ArrayList<>();
}
