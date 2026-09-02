package com.codeaudit.code_audit_backend.agent;

interface SecurityAgentStaticVerifier {

    boolean supports(SecurityAgentCandidate candidate);

    SecurityAgentVerifyResult verify(SecurityAgentAnalysisContext context,
                                     SecurityAgentCandidate candidate) throws Exception;
}
