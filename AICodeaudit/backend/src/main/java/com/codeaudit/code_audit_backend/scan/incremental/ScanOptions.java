package com.codeaudit.code_audit_backend.scan.incremental;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import lombok.Data;

import java.util.List;

@Data
@JsonIgnoreProperties(ignoreUnknown = true)
public class ScanOptions {

    /** auto | full | incremental */
    private String scanMode;

    private Long baseTaskId;

    private String baseRevision;

    private List<String> changedFiles;

    public static final String MODE_AUTO = "auto";
    public static final String MODE_FULL = "full";
    public static final String MODE_INCREMENTAL = "incremental";

    public boolean requestsIncremental() {
        return MODE_INCREMENTAL.equalsIgnoreCase(normalize(scanMode))
                || MODE_AUTO.equalsIgnoreCase(normalize(scanMode));
    }

    public boolean requestsFull() {
        return MODE_FULL.equalsIgnoreCase(normalize(scanMode));
    }

    private String normalize(String value) {
        return value == null ? "" : value.trim().toLowerCase();
    }
}
