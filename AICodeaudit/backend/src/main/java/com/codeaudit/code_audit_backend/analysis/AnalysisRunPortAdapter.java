package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.scan.AnalysisRunPort;
import org.springframework.stereotype.Component;

/**
 * {@link AnalysisRunPort} 适配器（留 backend）：转发到被并行修改占用的
 * {@link AnalysisRunService}，使 scan 域平移（批次六）不再依赖该类本体。
 * 占用解除、AnalysisRunService 随 scan-orch 模块归位后本适配器可退役
 * （由 AnalysisRunService 直接实现 AnalysisRunPort）。
 */
@Component
public class AnalysisRunPortAdapter implements AnalysisRunPort {

    private final AnalysisRunService analysisRunService;

    public AnalysisRunPortAdapter(AnalysisRunService analysisRunService) {
        this.analysisRunService = analysisRunService;
    }

    @Override
    public void complete(com.codeaudit.code_audit_backend.analysis.AnalysisResult result) {
        analysisRunService.complete(result);
    }
}
