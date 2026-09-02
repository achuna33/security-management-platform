package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

/** Structured taint outcomes while preserving the legacy Boolean projection. */
public final class TaintTrackingReport {

    private final Map<String, Boolean> legacyVerdicts;
    private final Map<String, FindingVerdict> verdicts;
    private final Map<String, String> reasons;
    private final String globalDegradationReason;

    public TaintTrackingReport(Map<String, Boolean> legacyVerdicts,
                               Map<String, FindingVerdict> verdicts,
                               Map<String, String> reasons,
                               String globalDegradationReason) {
        this.legacyVerdicts = immutableCopy(legacyVerdicts);
        this.verdicts = immutableCopy(verdicts);
        this.reasons = immutableCopy(reasons);
        this.globalDegradationReason = globalDegradationReason;
    }

    public static TaintTrackingReport fromLegacy(Map<String, Boolean> legacyVerdicts) {
        Map<String, FindingVerdict> structured = new HashMap<String, FindingVerdict>();
        if (legacyVerdicts != null) {
            for (Map.Entry<String, Boolean> entry : legacyVerdicts.entrySet()) {
                structured.put(entry.getKey(), Boolean.TRUE.equals(entry.getValue())
                        ? FindingVerdict.PROVEN : FindingVerdict.NOT_REACHABLE);
            }
        }
        return new TaintTrackingReport(legacyVerdicts, structured,
                Collections.<String, String>emptyMap(), null);
    }

    public static TaintTrackingReport degraded(String reason) {
        return new TaintTrackingReport(
                Collections.<String, Boolean>emptyMap(),
                Collections.<String, FindingVerdict>emptyMap(),
                Collections.<String, String>emptyMap(),
                reason);
    }

    public Map<String, Boolean> getLegacyVerdicts() {
        return legacyVerdicts;
    }

    public String getGlobalDegradationReason() {
        return globalDegradationReason;
    }

    public FindingVerdict lookupVerdict(Long ruleId, String findingKey) {
        return lookup(verdicts, ruleId, findingKey);
    }

    public String lookupReason(Long ruleId, String findingKey) {
        String reason = lookup(reasons, ruleId, findingKey);
        return reason != null ? reason : globalDegradationReason;
    }

    public static void record(Map<String, Boolean> legacyVerdicts,
                              Map<String, FindingVerdict> verdicts,
                              Map<String, String> reasons,
                              Long ruleId,
                              String findingKey,
                              FindingVerdict verdict,
                              String reason) {
        String qualifiedKey = TaintFindingKeys.qualified(ruleId, findingKey);
        FindingVerdict merged = verdicts.compute(qualifiedKey, (key, previous) -> {
            FindingVerdict selected = previous == null ? verdict : strongerVerdict(previous, verdict);
            if (selected == verdict && selected != previous) {
                if (reason != null && !reason.trim().isEmpty()) {
                    reasons.put(key, reason);
                } else {
                    reasons.remove(key);
                }
            } else if (selected == verdict && reason != null && !reason.trim().isEmpty()) {
                reasons.putIfAbsent(key, reason);
            }
            return selected;
        });
        Boolean legacyHit = merged != null ? merged.toLegacyHit() : null;
        if (legacyHit != null) {
            TaintFindingKeys.record(legacyVerdicts, ruleId, findingKey, legacyHit.booleanValue());
        } else {
            legacyVerdicts.remove(qualifiedKey);
        }
    }

    private static FindingVerdict strongerVerdict(FindingVerdict previous, FindingVerdict current) {
        return strength(current) > strength(previous) ? current : previous;
    }

    private static int strength(FindingVerdict verdict) {
        if (verdict == FindingVerdict.PROVEN) {
            return 5;
        }
        if (verdict == FindingVerdict.SANITIZED) {
            return 4;
        }
        if (verdict == FindingVerdict.INCONCLUSIVE) {
            return 3;
        }
        if (verdict == FindingVerdict.CANDIDATE) {
            return 2;
        }
        return verdict == FindingVerdict.NOT_REACHABLE ? 1 : 0;
    }

    private static <T> T lookup(Map<String, T> values, Long ruleId, String findingKey) {
        if (values == null || values.isEmpty()) {
            return null;
        }
        String qualifiedKey = TaintFindingKeys.qualified(ruleId, findingKey);
        if (values.containsKey(qualifiedKey)) {
            return values.get(qualifiedKey);
        }
        return values.get(findingKey);
    }

    private static <K, V> Map<K, V> immutableCopy(Map<K, V> source) {
        return source == null
                ? Collections.<K, V>emptyMap()
                : Collections.unmodifiableMap(new HashMap<K, V>(source));
    }
}
