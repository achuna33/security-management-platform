package com.codeaudit.code_audit_backend.analysis;

import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * 默认引擎分析运行取消登记（DEFAULT-P1-06）。
 */
public final class AnalysisCancellationRegistry {

    private final ConcurrentHashMap<String, AtomicBoolean> flags = new ConcurrentHashMap<String, AtomicBoolean>();
    private final ConcurrentHashMap<String, Thread> runners = new ConcurrentHashMap<String, Thread>();

    public void begin(String analysisRunId) {
        if (analysisRunId == null) {
            return;
        }
        // putIfAbsent 而非 put：cancel() 先于 begin() 到达（提交前取消）时不得覆盖丢失取消标志。
        flags.putIfAbsent(analysisRunId, new AtomicBoolean(false));
        runners.put(analysisRunId, Thread.currentThread());
    }

    public void cancel(String analysisRunId) {
        if (analysisRunId == null) {
            return;
        }
        AtomicBoolean flag = flags.get(analysisRunId);
        if (flag == null) {
            flag = new AtomicBoolean(true);
            flags.put(analysisRunId, flag);
        } else {
            flag.set(true);
        }
        Thread runner = runners.get(analysisRunId);
        if (runner != null && runner != Thread.currentThread()) {
            runner.interrupt();
        }
    }

    public boolean isCancelled(String analysisRunId) {
        if (analysisRunId == null) {
            return false;
        }
        AtomicBoolean flag = flags.get(analysisRunId);
        return flag != null && flag.get();
    }

    public void end(String analysisRunId) {
        if (analysisRunId == null) {
            return;
        }
        flags.remove(analysisRunId);
        runners.remove(analysisRunId);
    }
}
