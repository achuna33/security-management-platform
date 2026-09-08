package com.codeaudit.code_audit_backend.analysis;

import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

@Component
@Slf4j
public class StaticAnalysisEngineRegistry {

    private final Map<String, StaticAnalysisEngine> engines = new HashMap<String, StaticAnalysisEngine>();

    public StaticAnalysisEngineRegistry(List<StaticAnalysisEngine> engineList) {
        if (engineList == null) {
            return;
        }
        for (StaticAnalysisEngine engine : engineList) {
            if (engine == null || engine.engineCodes() == null) {
                continue;
            }
            for (String code : engine.engineCodes()) {
                String normalized = AnalysisEngineCodes.normalize(code);
                StaticAnalysisEngine existing = engines.put(normalized, engine);
                if (existing != null && existing != engine) {
                    throw new IllegalStateException("重复的静态分析引擎编码: " + normalized);
                }
                log.info("Static analysis engine registered: alias={} target={}", normalized, engine.engineCode());
            }
        }
    }

    public StaticAnalysisEngine resolve(String engineCode) {
        String normalized = AnalysisEngineCodes.normalize(engineCode);
        StaticAnalysisEngine engine = engines.get(normalized);
        if (engine == null && AnalysisEngineCodes.isInternalFast(normalized)) {
            engine = engines.get(AnalysisEngineCodes.INTERNAL_FAST);
        }
        if (engine == null) {
            throw new IllegalArgumentException("不支持的静态分析引擎: " + engineCode);
        }
        return engine;
    }
}
