package com.codeaudit.code_audit_backend.component;

import lombok.Builder;
import lombok.Value;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Value
@Builder(toBuilder = true)
public class ComponentScanResult {

    public static final String STATUS_SUCCESS = "success";
    public static final String STATUS_PARTIAL = "partial";
    public static final String STATUS_SKIPPED = "skipped";
    public static final String STATUS_FAILED = "failed";

    String status;
    int totalComponents;
    int vulnerableComponents;
    int totalComponentVulns;
    String dataSource;
    List<String> warnings;
    Map<String, Long> byEcosystem;
    Map<String, Object> intelSnapshot;

    public static ComponentScanResult skipped(String reason) {
        return ComponentScanResult.builder()
                .status(STATUS_SKIPPED)
                .totalComponents(0)
                .vulnerableComponents(0)
                .totalComponentVulns(0)
                .dataSource("none")
                .warnings(singletonWarning(reason))
                .byEcosystem(new LinkedHashMap<String, Long>())
                .build();
    }

    public static ComponentScanResult failed(String reason) {
        return ComponentScanResult.builder()
                .status(STATUS_FAILED)
                .totalComponents(0)
                .vulnerableComponents(0)
                .totalComponentVulns(0)
                .dataSource("none")
                .warnings(singletonWarning(reason))
                .byEcosystem(new LinkedHashMap<String, Long>())
                .build();
    }

    private static List<String> singletonWarning(String reason) {
        List<String> warnings = new ArrayList<String>();
        warnings.add(reason);
        return warnings;
    }
}
