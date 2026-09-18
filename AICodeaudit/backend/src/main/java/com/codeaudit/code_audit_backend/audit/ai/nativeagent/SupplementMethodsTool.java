package com.codeaudit.code_audit_backend.audit.ai.nativeagent;

import com.codeaudit.code_audit_backend.audit.ai.AiAuditAnswerParser;
import com.codeaudit.code_audit_backend.audit.ai.CallChainAuditContext;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.audit.ai.supplement.SupplementMethodRequest;
import com.codeaudit.code_audit_backend.audit.ai.supplement.SupplementMethodResult;
import com.codeaudit.code_audit_backend.audit.ai.supplement.SupplementMethodService;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 进程内补码：禁止 HTTP 打 {@code /api/ai-audit/supplement-methods}。
 */
public final class SupplementMethodsTool implements AgentTool {

    public static final String NAME = "supplement_methods";

    private final SupplementMethodService supplementMethodService;

    public SupplementMethodsTool(SupplementMethodService supplementMethodService) {
        this.supplementMethodService = supplementMethodService;
    }

    @Override
    public String name() {
        return NAME;
    }

    @Override
    public String description() {
        return "按 requested_methods 从调用链/制品取码，进程内执行";
    }

    @Override
    public String execute(Map<String, Object> args) {
        if (supplementMethodService == null || args == null) {
            return "";
        }
        NativeAgentAuditContext ctx = (NativeAgentAuditContext) args.get("context");
        AiAuditAnswerParser.ParsedAiAnswer parsed =
                (AiAuditAnswerParser.ParsedAiAnswer) args.get("parsed");
        if (ctx == null || parsed == null) {
            return "";
        }
        if (ctx.getChunkResolver() != null) {
            return ctx.getChunkResolver().resolve(parsed, ctx.getSupplementedSignatures());
        }
        CallChainAuditContext callChain = ctx.getCallChain();
        ProjectArchiveSession archive = ctx.getArchiveSession();
        List<String> methods = parsed.requestedMethods != null
                ? new ArrayList<String>(parsed.requestedMethods) : new ArrayList<String>();
        Set<String> already = ctx.getSupplementedSignatures() != null
                ? ctx.getSupplementedSignatures() : new LinkedHashSet<String>();
        SupplementMethodRequest request = SupplementMethodRequest.builder()
                .projectId(ctx.getProjectId())
                .defectId(ctx.getDefectId())
                .requestedMethods(methods)
                .legacyMethod(parsed.method)
                .alreadySupplemented(already)
                .build();
        SupplementMethodResult result = supplementMethodService.resolve(callChain, archive, request);
        if (result == null) {
            return "";
        }
        if (result.getSupplementText() != null && !result.getSupplementText().trim().isEmpty()) {
            return result.getSupplementText();
        }
        return result.getGuidance() != null ? result.getGuidance() : "";
    }
}
