package com.codeaudit.code_audit_backend.audit.ai.nativeagent;

import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Component;

import java.util.concurrent.TimeUnit;

/**
 * 自建 Agent 观测。无 MeterRegistry 时静默跳过。
 */
@Component
public class NativeAgentMetrics {

    private final ObjectProvider<MeterRegistry> registryProvider;

    public NativeAgentMetrics(ObjectProvider<MeterRegistry> registryProvider) {
        this.registryProvider = registryProvider;
    }

    public void llmCall(long latencyMs) {
        MeterRegistry registry = registry();
        if (registry == null) {
            return;
        }
        registry.counter("ai.agent.llm.calls").increment();
        Timer.builder("ai.agent.llm.latency_ms")
                .publishPercentileHistogram()
                .register(registry)
                .record(Math.max(0L, latencyMs), TimeUnit.MILLISECONDS);
    }

    public void supplementRound() {
        MeterRegistry registry = registry();
        if (registry != null) {
            registry.counter("ai.agent.supplement.rounds").increment();
        }
    }

    public void retry(String kind) {
        MeterRegistry registry = registry();
        if (registry != null) {
            registry.counter("ai.agent.retry", "kind", kind == null ? "unknown" : kind).increment();
        }
    }

    public void contextIncomplete() {
        MeterRegistry registry = registry();
        if (registry != null) {
            registry.counter("ai.agent.context_incomplete").increment();
        }
    }

    private MeterRegistry registry() {
        return registryProvider == null ? null : registryProvider.getIfAvailable();
    }
}
