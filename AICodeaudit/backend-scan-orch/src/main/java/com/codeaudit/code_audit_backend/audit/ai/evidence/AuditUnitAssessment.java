package com.codeaudit.code_audit_backend.audit.ai.evidence;

import lombok.Data;
import java.util.ArrayList;
import java.util.List;

@Data
public class AuditUnitAssessment {
    private int contractVersion = 2;
    private Long assessmentId;
    private Long planUnitId;
    private int attemptNo;
    private String runFingerprint;
    private String scope;
    private ExecutionState executionState = ExecutionState.PENDING;
    private SemanticCoverage semanticCoverage = SemanticCoverage.OPEN;
    private String validatorVersion;
    private List<Claim> claims = new ArrayList<Claim>();
    private List<Finding> findings = new ArrayList<Finding>();
    private List<Debt> debts = new ArrayList<Debt>();
    @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_EMPTY)
    private List<AuditEvidenceGapTarget> evidenceGapTargets = new ArrayList<AuditEvidenceGapTarget>();
    private List<String> receipts = new ArrayList<String>();
    private java.util.Map<String, SourceEvidenceBundle> evidenceMetadata = new java.util.LinkedHashMap<String, SourceEvidenceBundle>();
    private java.util.Map<String, SourceEvidenceRequirement> sourceRequirements = new java.util.LinkedHashMap<String, SourceEvidenceRequirement>();
    private java.util.Map<String, List<String>> claimSourceRequirements = new java.util.LinkedHashMap<String, List<String>>();
    private long tokensIn;
    private long tokensOut;
    private int llmCalls;
    private int toolCalls;
    private long durationMs;
    private Review review;
    private Continuation continuation;
    /** §9.2 服务端构建的授权分析证据扩展；模型不可提交该字段（提交即记债务并忽略）。 */
    @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
    private AuditAuthorizationAnalysis authorizationAnalysis;

    @Data
    public static class Continuation {
        private String policyVersion;
        private Long previousAssessmentId;
        private int roundsUsed;
        private List<String> inheritedReceiptIds = new ArrayList<String>();
        private List<ContinuationStep> steps = new ArrayList<ContinuationStep>();
        private String disposition;
    }

    @Data
    public static class ContinuationStep {
        private int round;
        private String kind;
        private List<String> targetClaimIds = new ArrayList<String>();
        private int newEvidenceRanges;
        private int resolvedClaims;
        @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_EMPTY)
        private List<String> targetGapIds = new ArrayList<String>();
        @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_DEFAULT)
        private int deliveredGapTargets;
    }

    @Data
    public static class Review {
        private String policyVersion;
        private String sampleSeed;
        private String stratum;
        private double inclusionProbability;
        private boolean selected;
        private String selectionReason;
        private String state;
        private List<String> publishableFindingKeys = new ArrayList<String>();
        private List<String> conflictingClaimIds = new ArrayList<String>();
        private AuditUnitAssessment independentAssessment;
        private java.util.Map<String, FindingReviewEvidence> inheritedFindingReviews =
                new java.util.LinkedHashMap<String, FindingReviewEvidence>();
    }

    @Data
    public static class FindingReviewEvidence {
        private String runFingerprint;
        private String scope;
        private int reviewedAttemptNo;
        private String validatorVersion;
        private Finding finding;
        private List<Claim> claims = new ArrayList<Claim>();
        private java.util.Map<String, SourceEvidenceBundle> evidenceMetadata =
                new java.util.LinkedHashMap<String, SourceEvidenceBundle>();
    }

    public enum Dimension { IDENTITY, ACTION, OBJECT, TENANT, FIELD, STATE }
    public enum ClaimResult { SATISFIED, VIOLATED, UNKNOWN, NOT_APPLICABLE }
    public enum ExecutionState { PENDING, RUNNING, COMPLETED, FAILED, CANCELLED, BLOCKED }
    public enum SemanticCoverage { OPEN, CLOSED }

    @Data
    public static class CodeObservation {
        private String kind;
        private String operationRef;
        private String gapId;
        private String receiptId;
        private String symbol;
    }

    @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
    private CodeObservation codeObservation;

    @Data
    public static class Claim {
        private String claimId;
        private Dimension dimension;
        private String subjectRef;
        private String actionRef;
        private String resourceRef;
        private String applicableScope;
        private ClaimResult result = ClaimResult.UNKNOWN;
        private List<String> evidenceRefs = new ArrayList<String>();
        private String reasonCode;
        private String reason;
    }

    @Data
    public static class Finding {
        private String findingKey;
        private String category;
        private List<String> affectedScopes = new ArrayList<String>();
        private List<String> violatedClaims = new ArrayList<String>();
        private String operationAnchor;
        private String boundaryAnchor;
        private List<String> witnessPath = new ArrayList<String>();
        private List<String> evidenceRefs = new ArrayList<String>();
        private String preconditions;
        private String counterEvidence;
        private String conclusion;
    }

    @Data
    public static class Debt {
        private String debtId;
        private String claimId;
        private String kind;
        private String targetRef;
        private String requestedAction;
        private int attempts;
        private String blockedBy;
        private String nextCursor;
        private String disposition = "OPEN";
    }
}
