package com.codeaudit.code_audit_backend.alert.rule;

import com.codeaudit.code_audit_backend.alert.AlertProperties;
import com.codeaudit.code_audit_backend.alert.AlertSignal;
import com.codeaudit.code_audit_backend.model.AlertRecord;
import com.codeaudit.code_audit_backend.repository.AnalysisRunRepository;
import com.codeaudit.code_audit_backend.repository.AnalysisRunRepository.DegradedReasonProjection;
import com.codeaudit.code_audit_backend.repository.AnalysisRunRepository.FallbackRateProjection;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * R1 fallback 触发率（方案 §4.1）：1h 窗口内按引擎统计降级 run 占比，
 * 超过阈值且样本量达标即 breach。degraded_reason 为 TEXT 自由串，按非空即降级统计，
 * 原因分组明细仅作告警摘要，不做枚举收敛。
 */
@Component
public class FallbackRateRule {

    private final AnalysisRunRepository analysisRunRepository;
    private final AlertProperties properties;
    private final Clock clock;

    @org.springframework.beans.factory.annotation.Autowired
    public FallbackRateRule(AnalysisRunRepository analysisRunRepository,
                            AlertProperties properties) {
        this(analysisRunRepository, properties, Clock.systemUTC());
    }

    public FallbackRateRule(AnalysisRunRepository analysisRunRepository,
                            AlertProperties properties,
                            Clock clock) {
        this.analysisRunRepository = analysisRunRepository;
        this.properties = properties;
        this.clock = clock == null ? Clock.systemUTC() : clock;
    }

    public List<AlertSignal> collect() {
        AlertProperties.FallbackRate config = properties.getFallbackRate();
        LocalDateTime cutoff = LocalDateTime.now(clock).minusMinutes(Math.max(1, config.getWindowMinutes()));
        List<FallbackRateProjection> rows = analysisRunRepository.aggregateFallbackStats(cutoff);
        List<AlertSignal> signals = new ArrayList<AlertSignal>();
        for (FallbackRateProjection row : rows) {
            String engine = row.getEngineCode();
            double rate = row.getTotal() == 0 ? 0.0 : row.getDegraded() * 100.0 / row.getTotal();
            boolean breach = row.getTotal() >= config.getMinRuns() && rate > config.getThresholdPercent();
            if (!breach) {
                signals.add(new AlertSignal(AlertRecord.RULE_FALLBACK_RATE, dedupKey(engine), false,
                        AlertRecord.SEVERITY_WARNING));
                continue;
            }
            Map<String, Object> reasons = new LinkedHashMap<String, Object>();
            for (DegradedReasonProjection reason : analysisRunRepository.aggregateDegradedReasons(cutoff, engine)) {
                reasons.put(reason.getReason(), Long.valueOf(reason.getCount()));
            }
            signals.add(new AlertSignal(AlertRecord.RULE_FALLBACK_RATE, dedupKey(engine), true,
                    AlertRecord.SEVERITY_WARNING)
                    .dimension("engineCode", engine)
                    .metric("name", "fallbackRatePercent")
                    .metric("value", round(rate))
                    .metric("threshold", Double.valueOf(config.getThresholdPercent()))
                    .metric("windowMinutes", Integer.valueOf(config.getWindowMinutes()))
                    .metric("totalRuns", Long.valueOf(row.getTotal()))
                    .metric("degradedRuns", Long.valueOf(row.getDegraded()))
                    .window("degradedReasons", reasons)
                    .summary(String.format(
                            "引擎 %s 最近 %d 分钟 fallback 率 %.1f%%（%d/%d），超过阈值 %.1f%%",
                            engine, config.getWindowMinutes(), rate, row.getDegraded(), row.getTotal(),
                            config.getThresholdPercent())));
        }
        return signals;
    }

    private String dedupKey(String engine) {
        return AlertRecord.RULE_FALLBACK_RATE + ":" + engine;
    }

    private static double round(double value) {
        return Math.round(value * 10.0) / 10.0;
    }
}
