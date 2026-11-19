package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.scan.inventory.EntryVariant;
import java.util.*;

public final class AuditReviewSampling {
    public static final String VERSION = "stratified-independent-review/2.0";
    public static final String SEED = "authorization-audit-v2";

    private AuditReviewSampling() {}

    public static Map<String, AuditUnitAssessment.Review> select(Long snapshotId, List<EntryVariant> entries) {
        if (snapshotId == null || entries == null || entries.size() > 5000) {
            throw new IllegalArgumentException("INVALID_REVIEW_POPULATION");
        }
        Map<String, List<EntryVariant>> strata = new TreeMap<String, List<EntryVariant>>();
        Set<String> keys = new HashSet<String>();
        for (EntryVariant entry : entries) {
            if (entry == null || entry.getEntryKey() == null || !snapshotId.equals(entry.getSnapshotId())
                    || !keys.add(entry.getEntryKey())) throw new IllegalArgumentException("INVALID_REVIEW_POPULATION");
            String stratum = AuditRunContext.digest(Arrays.asList(entry.getLanguage(), entry.getFramework(),
                    entry.getEntryKind(), entry.getResolution(), "IDENTITY/ACTION/OBJECT/TENANT/FIELD/STATE"));
            strata.computeIfAbsent(stratum, ignored -> new ArrayList<EntryVariant>()).add(entry);
        }
        Map<String, AuditUnitAssessment.Review> result = new LinkedHashMap<String, AuditUnitAssessment.Review>();
        for (Map.Entry<String, List<EntryVariant>> group : strata.entrySet()) {
            group.getValue().sort(Comparator.comparing(entry -> AuditRunContext.digest(
                    Arrays.asList(snapshotId, entry.getEntryKey(), VERSION, SEED))));
            int count = Math.max(1, (group.getValue().size() + 9) / 10);
            for (int index = 0; index < group.getValue().size(); index++) {
                AuditUnitAssessment.Review review = new AuditUnitAssessment.Review();
                review.setPolicyVersion(VERSION);
                review.setSampleSeed(SEED);
                review.setStratum(group.getKey());
                review.setInclusionProbability((double) count / group.getValue().size());
                review.setSelected(index < count);
                review.setSelectionReason(index < count ? "STRATIFIED_SAMPLE" : "NOT_SAMPLED");
                review.setState(index < count ? "NOT_EXECUTED" : "NOT_SELECTED");
                result.put(group.getValue().get(index).getEntryKey(), review);
            }
        }
        return result;
    }
}
