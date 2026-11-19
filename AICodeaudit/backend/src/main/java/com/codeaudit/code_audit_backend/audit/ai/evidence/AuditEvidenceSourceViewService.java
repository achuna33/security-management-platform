package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.model.AuditEvidenceSnapshot;
import com.codeaudit.code_audit_backend.model.AuditPlanEntity;
import com.codeaudit.code_audit_backend.repository.AuditPlanRepository;
import com.codeaudit.code_audit_backend.scan.inventory.EvidenceSnapshotBuilder;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;
import java.nio.charset.StandardCharsets;
import java.util.*;

@Service
@RequiredArgsConstructor
public class AuditEvidenceSourceViewService {
    private final AuditAssessmentViewService assessments;
    private final AuditPlanRepository plans;
    private final EvidenceSnapshotBuilder snapshots;
    private final ObjectMapper mapper;

    public Map<String, Object> source(Long planId, Long assessmentId, String receiptId) {
        Map<String, Object> authorized = assessments.assessment(planId, assessmentId);
        if (receiptId == null || !receiptId.matches("[a-f0-9]{64}")) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "INVALID_RECEIPT_ID");
        }
        JsonNode assessment = mapper.valueToTree(authorized.get("assessment"));
        boolean listed = false;
        for (JsonNode receipt : assessment.path("receipts")) {
            if (receiptId.equals(receipt.asText())) listed = true;
        }
        JsonNode stored = assessment.path("evidenceMetadata").path(receiptId);
        if (!listed || !stored.isObject()) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "RECEIPT_NOT_IN_ASSESSMENT");
        AuditPlanEntity plan = plans.findById(planId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "PLAN_NOT_FOUND"));
        try {
            AuditRunContext context = mapper.treeToValue(mapper.readTree(plan.getManifestJson()).path("runContext"), AuditRunContext.class);
            context.setPlanId(planId);
            if (!Integer.valueOf(2).equals(plan.getContractVersion())
                    || !plan.getProjectId().equals(authorized.get("projectId"))
                    || !plan.getSnapshotId().equals(context.getSnapshotId())
                    || !plan.getProjectId().equals(context.getProjectId())
                    || !plan.getRunFingerprint().equals(context.fingerprint())
                    || !plan.getRunFingerprint().equals(authorized.get("runFingerprint"))) {
                throw new IllegalArgumentException("PLAN_SOURCE_BINDING_CHANGED");
            }
            SourceEvidenceBundle metadata = mapper.treeToValue(stored, SourceEvidenceBundle.class);
            AuditEvidenceSnapshot snapshot = snapshots.requireReady(context.getProjectId(), context.getSnapshotId());
            if (!receiptId.equals(metadata.getDeliveryReceiptId()) || !"FOUND".equals(metadata.getResolution())
                    || !context.getSnapshotId().equals(metadata.getSnapshotId())
                    || !context.getArtifactRef().equals(metadata.getArtifactRef())
                    || !context.getArtifactSha256().equals(snapshot.getArtifactSha256())
                    || !context.getFactsDigest().equals(snapshot.getFactsDigest())
                    || metadata.getDeliveredRange() == null) throw new IllegalArgumentException("RECEIPT_SOURCE_BINDING_INVALID");
            SourceEvidenceBundle.Range range = metadata.getDeliveredRange();
            try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
                SourceEvidenceBundle read = session.readEntryRange(metadata.getFile(), range.getStartLine(), range.getStartColumn(),
                        range.getEndLine(), 24000);
                if (!"FOUND".equals(read.getResolution()) || !Objects.equals(metadata.getSourceSha256(), read.getSourceSha256())) {
                    throw new IllegalArgumentException("SOURCE_HASH_CHANGED");
                }
                String content = exactDeliveredContent(read.getContent(), range);
                if (!Objects.equals(metadata.getDeliveredSha256(), SourceEvidenceBundle.sha256(content.getBytes(StandardCharsets.UTF_8)))) {
                    throw new IllegalArgumentException("DELIVERED_HASH_CHANGED");
                }
                metadata.setContent(null);
                Map<String, Object> result = new LinkedHashMap<>();
                result.put("contractVersion", 2); result.put("planId", planId); result.put("assessmentId", assessmentId);
                result.put("receiptId", receiptId); result.put("sourceVerified", true); result.put("displayOnly", true);
                result.put("metadata", metadata); result.put("content", content);
                return result;
            }
        } catch (java.io.IOException | RuntimeException exception) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "SNAPSHOT_SOURCE_OR_RECEIPT_UNAVAILABLE");
        }
    }

    private static String exactDeliveredContent(String content, SourceEvidenceBundle.Range range) {
        if (content == null || range.getEndLine() < range.getStartLine() || range.getEndColumnExclusive() < 1) {
            throw new IllegalArgumentException("INVALID_DELIVERED_RANGE");
        }
        int end;
        if (range.getStartLine() == range.getEndLine()) {
            end = range.getEndColumnExclusive() - range.getStartColumn();
        } else {
            end = 0;
            for (int line = range.getStartLine(); line < range.getEndLine(); line++) {
                int newline = content.indexOf('\n', end);
                if (newline < 0) throw new IllegalArgumentException("DELIVERED_RANGE_NOT_RETAINED");
                end = newline + 1;
            }
            end += range.getEndColumnExclusive() - 1;
        }
        if (end < 0 || end > content.length() || end > 24000) throw new IllegalArgumentException("DELIVERED_RANGE_NOT_RETAINED");
        return content.substring(0, end);
    }
}
