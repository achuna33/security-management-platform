package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.scan.ScanCancelledException;
import com.codeaudit.code_audit_backend.scan.ScanProgressReporter;
import com.codeaudit.code_audit_backend.scan.ScanStage;

/**
 * 把引擎级取消登记接到扫描进度检查点，使 SAST/污点/落库在 checkCancelled 时中断。
 */
public final class EngineCancelProgressReporter implements ScanProgressReporter {

    private final ScanProgressReporter delegate;
    private final String analysisRunId;
    private final AnalysisCancellationRegistry registry;

    public EngineCancelProgressReporter(ScanProgressReporter delegate,
                                        String analysisRunId,
                                        AnalysisCancellationRegistry registry) {
        this.delegate = delegate;
        this.analysisRunId = analysisRunId;
        this.registry = registry;
    }

    @Override
    public void update(int progressPercent, ScanStage stage, String detailMessage) {
        checkCancelled();
        if (delegate != null) {
            delegate.update(progressPercent, stage, detailMessage);
        }
    }

    @Override
    public void checkCancelled() {
        if (registry != null && registry.isCancelled(analysisRunId)) {
            throw new ScanCancelledException("分析运行已取消: " + analysisRunId);
        }
        if (Thread.currentThread().isInterrupted()) {
            throw new ScanCancelledException("分析运行被中断: " + analysisRunId);
        }
        if (delegate != null) {
            delegate.checkCancelled();
        }
    }
}
