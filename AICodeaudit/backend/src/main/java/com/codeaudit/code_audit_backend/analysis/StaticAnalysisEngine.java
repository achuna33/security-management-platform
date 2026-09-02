package com.codeaudit.code_audit_backend.analysis;

import java.io.IOException;
import java.util.Collections;
import java.util.Set;

public interface StaticAnalysisEngine {

    String engineCode();

    default Set<String> engineCodes() {
        return Collections.singleton(engineCode());
    }

    AnalysisCapabilities capabilities();

    AnalysisHandle submit(AnalysisRequest request) throws IOException;

    AnalysisStatus query(String analysisRunId);

    AnalysisResult collect(String analysisRunId) throws IOException;

    void cancel(String analysisRunId);
}
