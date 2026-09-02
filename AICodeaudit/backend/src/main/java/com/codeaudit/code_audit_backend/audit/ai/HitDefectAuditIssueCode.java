package com.codeaudit.code_audit_backend.audit.ai;

public final class HitDefectAuditIssueCode {

    public static final String NO_CALL_GRAPH = "no_call_graph";
    public static final String NO_FRAMES = "no_frames";
    public static final String CANCELLED = "cancelled";
    public static final String TIMEOUT = "timeout";
    public static final String WORKFLOW_FAILED = "workflow_failed";
    public static final String MODEL_EMPTY_RESPONSE = "model_empty_response";
    public static final String MODEL_REQUEST_FAILED = "model_request_failed";
    public static final String MAX_ITERATIONS_EXHAUSTED = "max_iterations_exhausted";
    public static final String PERSIST_FAILED = "persist_failed";
    public static final String INTERRUPTED = "interrupted";

    private HitDefectAuditIssueCode() {
    }
}
