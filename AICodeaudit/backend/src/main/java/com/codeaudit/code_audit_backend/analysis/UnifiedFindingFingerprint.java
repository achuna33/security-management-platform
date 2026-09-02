package com.codeaudit.code_audit_backend.analysis;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;

/** Stable across line movement and engine changes when the semantic path is unchanged. */
public final class UnifiedFindingFingerprint {

    private UnifiedFindingFingerprint() {
    }

    public static String compute(UnifiedFinding finding) {
        if (finding == null) {
            throw new IllegalArgumentException("finding must not be null");
        }
        StringBuilder input = new StringBuilder("unified-finding/v1");
        append(input, normalize(firstNonBlank(finding.getType(), finding.getRuleCode(), finding.getTitle())));

        List<EvidenceStep> evidence = finding.getEvidence() == null
                ? new ArrayList<EvidenceStep>()
                : new ArrayList<EvidenceStep>(finding.getEvidence());
        evidence.sort(Comparator.comparingInt(UnifiedFindingFingerprint::sequence));
        for (EvidenceStep step : evidence) {
            if (step == null) {
                continue;
            }
            append(input, normalize(step.getRole()));
            append(input, normalize(firstNonBlank(
                    step.getLogicalId(), step.getMethodSignature(), step.getMethodName(), step.getFile())));
        }
        if (evidence.isEmpty()) {
            append(input, normalize(finding.getFile()));
            append(input, normalize(finding.getMethodName()));
        }
        return sha256(input.toString());
    }

    private static int sequence(EvidenceStep step) {
        return step != null && step.getSequence() != null ? step.getSequence().intValue() : Integer.MAX_VALUE;
    }

    private static String firstNonBlank(String... values) {
        if (values == null) {
            return "";
        }
        for (String value : values) {
            if (value != null && !value.trim().isEmpty()) {
                return value;
            }
        }
        return "";
    }

    private static String normalize(String value) {
        return value == null ? "" : value.trim().replace('\\', '/').toLowerCase(Locale.ROOT);
    }

    private static void append(StringBuilder target, String value) {
        String text = value == null ? "" : value;
        target.append(text.length()).append(':').append(text).append(';');
    }

    private static String sha256(String value) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] bytes = digest.digest(value.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(bytes.length * 2);
            for (byte item : bytes) {
                hex.append(String.format("%02x", item & 0xff));
            }
            return hex.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is unavailable", e);
        }
    }
}
