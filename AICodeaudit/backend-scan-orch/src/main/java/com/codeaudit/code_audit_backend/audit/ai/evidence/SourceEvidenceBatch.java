package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.alibaba.fastjson2.JSON;
import lombok.Data;
import java.util.ArrayList;
import java.util.List;

@Data
public class SourceEvidenceBatch {
    public static final String KIND = "source_evidence_batch";
    public static final String VERSION = "source-evidence-batch/2.0";
    private int contractVersion = 2;
    private String kind = KIND;
    private List<SourceEvidenceBundle> sources = new ArrayList<SourceEvidenceBundle>();
    private String unverifiedText;
    private boolean truncated;
    private int omittedSources;
    private int omittedUnverifiedChars;

    public String encodeWithin(int maxChars) {
        String original = JSON.toJSONString(this);
        if (maxChars <= 0 || original.length() <= maxChars) return original;
        SourceEvidenceBatch base = JSON.parseObject(original, SourceEvidenceBatch.class);
        base.setTruncated(true);
        if (base.getSources() == null) base.setSources(new ArrayList<SourceEvidenceBundle>());
        for (int index = base.getSources().size() - 1; index >= 0; index--) {
            if (base.getSources().get(index) == null) {
                base.getSources().remove(index); base.setOmittedSources(base.getOmittedSources() + 1);
            }
        }
        if (base.getUnverifiedText() != null) {
            base.setOmittedUnverifiedChars(base.getOmittedUnverifiedChars() + base.getUnverifiedText().length());
            base.setUnverifiedText(null);
        }
        while (!base.getSources().isEmpty() && limited(base, 0).length() > maxChars) {
            base.getSources().remove(base.getSources().size() - 1);
            base.setOmittedSources(base.getOmittedSources() + 1);
        }
        String best = limited(base, 0);
        if (best.length() > maxChars) {
            String failure = "{\"contractVersion\":2,\"resolution\":\"ERROR\",\"reasonCode\":\"DELIVERY_LIMIT\"}";
            return failure.length() <= maxChars ? failure : maxChars >= 2 ? "{}" : "0";
        }
        int lower = 0;
        int upper = 0;
        for (SourceEvidenceBundle source : base.getSources()) {
            upper = Math.max(upper, source.getContent() == null ? 0 : source.getContent().length());
        }
        while (lower <= upper) {
            int middle = lower + (upper - lower) / 2;
            String candidate = limited(base, middle);
            if (candidate.length() <= maxChars) { best = candidate; lower = middle + 1; }
            else upper = middle - 1;
        }
        return best;
    }

    private String limited(SourceEvidenceBatch base, int contentChars) {
        SourceEvidenceBatch candidate = JSON.parseObject(JSON.toJSONString(base), SourceEvidenceBatch.class);
        for (SourceEvidenceBundle source : candidate.getSources()) {
            if (source.getContent() != null && source.getExtractedRange() != null) source.limitContent(contentChars);
        }
        return JSON.toJSONString(candidate);
    }
}
