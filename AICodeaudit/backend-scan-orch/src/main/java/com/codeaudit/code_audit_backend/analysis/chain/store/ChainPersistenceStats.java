package com.codeaudit.code_audit_backend.analysis.chain.store;

import org.springframework.stereotype.Component;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

/**
 * 链持久化计数器（TODO-153/PR-E，H1–H5 归因）：persistAuditChains 各分支打点。
 * <ul>
 *   <li>{@code attempted}：挂载点调用次数；</li>
 *   <li>{@code snapshotChains}/{@code envelopeChains}/{@code phpMapperChains}：三通路物化链数；</li>
 *   <li>{@code skippedNoInput}：无 chains/无 callGraph（存量 finding 形态，H1）；</li>
 *   <li>{@code skippedUnknownFormat}：callGraphJson 非空但非 v2 信封/无快照/无 mapperCallerGraph（H4）；</li>
 *   <li>{@code failures}：落库异常（仅告警被吞，H5）。</li>
 * </ul>
 * 进程内累计（AtomicLong，无锁）；诊断端点读取（GET /api/ai-audit/chain-fusion/diagnostics）。
 */
@Component
public class ChainPersistenceStats {

    private final AtomicLong attempted = new AtomicLong();
    private final AtomicLong snapshotChains = new AtomicLong();
    private final AtomicLong envelopeChains = new AtomicLong();
    private final AtomicLong phpMapperChains = new AtomicLong();
    private final AtomicLong skippedNoInput = new AtomicLong();
    private final AtomicLong skippedUnknownFormat = new AtomicLong();
    private final AtomicLong failures = new AtomicLong();

    public void incrementAttempted() {
        attempted.incrementAndGet();
    }

    public void addSnapshotChains(int count) {
        snapshotChains.addAndGet(count);
    }

    public void addEnvelopeChains(int count) {
        envelopeChains.addAndGet(count);
    }

    public void addPhpMapperChains(int count) {
        phpMapperChains.addAndGet(count);
    }

    public void incrementSkippedNoInput() {
        skippedNoInput.incrementAndGet();
    }

    public void incrementSkippedUnknownFormat() {
        skippedUnknownFormat.incrementAndGet();
    }

    public void incrementFailures() {
        failures.incrementAndGet();
    }

    /** 诊断快照（有序，键稳定供前端/脚本消费）。 */
    public Map<String, Long> snapshot() {
        Map<String, Long> snapshot = new LinkedHashMap<String, Long>();
        snapshot.put("attempted", attempted.get());
        snapshot.put("snapshotChains", snapshotChains.get());
        snapshot.put("envelopeChains", envelopeChains.get());
        snapshot.put("phpMapperChains", phpMapperChains.get());
        snapshot.put("skippedNoInput", skippedNoInput.get());
        snapshot.put("skippedUnknownFormat", skippedUnknownFormat.get());
        snapshot.put("failures", failures.get());
        return snapshot;
    }

    /** 测试/重置用。 */
    public void reset() {
        attempted.set(0);
        snapshotChains.set(0);
        envelopeChains.set(0);
        phpMapperChains.set(0);
        skippedNoInput.set(0);
        skippedUnknownFormat.set(0);
        failures.set(0);
    }
}
