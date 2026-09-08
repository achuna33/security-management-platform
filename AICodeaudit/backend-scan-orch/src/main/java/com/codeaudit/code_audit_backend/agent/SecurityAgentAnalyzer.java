package com.codeaudit.code_audit_backend.agent;

import java.util.List;

public interface SecurityAgentAnalyzer {
    String module();

    List<SecurityAgentCandidate> analyze(SecurityAgentAnalysisContext context) throws Exception;
}
