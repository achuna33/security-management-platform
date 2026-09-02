package com.codeaudit.code_audit_backend.audit.php;

import lombok.Builder;
import lombok.Value;

import java.util.Collections;
import java.util.Set;

@Value
@Builder
public class PhpProjectDetectionResult {
    boolean phpProject;
    PhpFrameworkProfile framework;
    int phpFileCount;
    boolean composerPresent;
    Set<String> matchedSignals;

    public Set<String> safeMatchedSignals() {
        return matchedSignals != null ? matchedSignals : Collections.<String>emptySet();
    }

    public static PhpProjectDetectionResult none() {
        return PhpProjectDetectionResult.builder()
                .phpProject(false)
                .framework(PhpFrameworkProfile.NONE)
                .phpFileCount(0)
                .composerPresent(false)
                .matchedSignals(Collections.<String>emptySet())
                .build();
    }
}
