package com.codeaudit.code_audit_backend.audit.ai;

import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * 根据调用栈规模自动选择发送策略，并规划分段批次。
 *
 * <p>规则（{@code ai.audit.send-mode=auto}）：
 * <ul>
 *   <li>帧数 ≥ frameThreshold，或</li>
 *   <li>可解析代码总字符 ≥ codeCharsThreshold，或</li>
 *   <li>预估 prompt 字符 ≥ promptCharsThreshold</li>
 * </ul>
 * 满足任一则走 {@link CallChainSendMode#SEGMENTED}，否则 {@link CallChainSendMode#FULL_ONCE}。
 */
@Component
@Slf4j
public class CallChainSendModeSelector {

    @Value("${ai.audit.send-mode:auto}")
    private String sendModeConfig;

    @Value("${ai.audit.segment.frame-threshold:8}")
    private int frameThreshold;

    @Value("${ai.audit.segment.code-chars-threshold:36000}")
    private int codeCharsThreshold;

    @Value("${ai.audit.segment.prompt-chars-threshold:40000}")
    private int promptCharsThreshold;

    @Value("${ai.audit.segment.batch-size:3}")
    private int segmentBatchSize;

    @Value("${ai.audit.sink-neighbor-frames:2}")
    private int sinkNeighborFrames;

    public CallChainSendPlan plan(CallChainAuditContext ctx) {
        if (ctx == null || !ctx.hasResolvableFrames()) {
            return CallChainSendPlan.builder()
                    .mode(CallChainSendMode.FULL_ONCE)
                    .reason("无可用调用链帧，回退 FULL_ONCE")
                    .frameCount(0)
                    .framesWithCode(0)
                    .totalCodeChars(0)
                    .promptCharsEstimate(0)
                    .batches(Collections.<List<CallChainFrame>>emptyList())
                    .build();
        }

        List<CallChainFrame> chain = ctx.getChainFrames();
        int frameCount = chain.size();
        int framesWithCode = 0;
        int totalCodeChars = 0;
        for (CallChainFrame f : chain) {
            String block = f.getMethodBlock();
            if (block != null && !block.isEmpty()) {
                framesWithCode++;
                totalCodeChars += block.length();
            }
        }
        int promptChars = ctx.getPromptCharCount();

        CallChainSendMode forced = CallChainSendMode.fromConfig(sendModeConfig);
        CallChainSendMode mode;
        String reason;
        if (forced != null) {
            mode = forced;
            reason = "配置强制 send-mode=" + sendModeConfig;
        } else {
            List<String> hits = new ArrayList<String>();
            if (frameCount >= frameThreshold) {
                hits.add("frames=" + frameCount + ">=" + frameThreshold);
            }
            if (totalCodeChars >= codeCharsThreshold) {
                hits.add("codeChars=" + totalCodeChars + ">=" + codeCharsThreshold);
            }
            if (promptChars >= promptCharsThreshold) {
                hits.add("promptChars=" + promptChars + ">=" + promptCharsThreshold);
            }
            if (!hits.isEmpty()) {
                mode = CallChainSendMode.SEGMENTED;
                reason = "自动选择 SEGMENTED：" + String.join(", ", hits);
            } else {
                mode = CallChainSendMode.FULL_ONCE;
                reason = "自动选择 FULL_ONCE：frames=" + frameCount
                        + ", codeChars=" + totalCodeChars
                        + ", promptChars=" + promptChars;
            }
        }

        List<List<CallChainFrame>> batches;
        if (mode == CallChainSendMode.SEGMENTED) {
            batches = buildSegmentedBatches(chain);
        } else {
            List<CallChainFrame> graded = ctx.getFrames() != null ? ctx.getFrames() : chain;
            batches = Collections.singletonList(new ArrayList<CallChainFrame>(graded));
        }

        log.info("调用栈发送策略 defectId={} mode={} reason={} batches={} frames={} codeChars={} promptChars={}",
                ctx.getDefectId(), mode, reason, batches.size(), frameCount, totalCodeChars, promptChars);

        return CallChainSendPlan.builder()
                .mode(mode)
                .reason(reason)
                .frameCount(frameCount)
                .framesWithCode(framesWithCode)
                .totalCodeChars(totalCodeChars)
                .promptCharsEstimate(promptChars)
                .batches(batches)
                .build();
    }

    /**
     * 第 0 批：入口 + Sink + Sink 邻近帧（关键窗口）；
     * 后续批次：其余有代码的中间帧，按 batchSize 切分。
     */
    List<List<CallChainFrame>> buildSegmentedBatches(List<CallChainFrame> chain) {
        int n = chain.size();
        Set<Integer> critical = new LinkedHashSet<Integer>();
        if (n > 0) {
            critical.add(n - 1);
            critical.add(0);
        }
        for (int d = 1; d <= Math.max(0, sinkNeighborFrames); d++) {
            int before = n - 1 - d;
            if (before > 0 && before < n - 1) {
                critical.add(before);
            }
        }

        List<Integer> criticalOrdered = new ArrayList<Integer>(critical);
        Collections.sort(criticalOrdered);
        List<CallChainFrame> first = new ArrayList<CallChainFrame>();
        for (int idx : criticalOrdered) {
            if (idx >= 0 && idx < n) {
                first.add(withFullCodeFlag(chain.get(idx)));
            }
        }

        List<CallChainFrame> remaining = new ArrayList<CallChainFrame>();
        for (int i = 0; i < n; i++) {
            if (critical.contains(i)) {
                continue;
            }
            CallChainFrame f = chain.get(i);
            if (f.getMethodBlock() != null && !f.getMethodBlock().isEmpty()) {
                remaining.add(withFullCodeFlag(f));
            }
        }

        List<List<CallChainFrame>> batches = new ArrayList<List<CallChainFrame>>();
        batches.add(first);
        int size = Math.max(1, segmentBatchSize);
        for (int i = 0; i < remaining.size(); i += size) {
            List<CallChainFrame> chunk = new ArrayList<CallChainFrame>();
            for (CallChainFrame f : remaining.subList(i, Math.min(i + size, remaining.size()))) {
                chunk.add(f);
            }
            batches.add(chunk);
        }
        return batches;
    }

    private static CallChainFrame withFullCodeFlag(CallChainFrame src) {
        if (src == null) {
            return null;
        }
        boolean hasCode = src.getMethodBlock() != null && !src.getMethodBlock().isEmpty();
        return CallChainFrame.builder()
                .logicalSignature(src.getLogicalSignature())
                .normalizedSignature(src.getNormalizedSignature())
                .className(src.getClassName())
                .methodName(src.getMethodName())
                .file(src.getFile())
                .line(src.getLine())
                .role(src.getRole())
                .codeSource(src.getCodeSource())
                .fullCode(hasCode && src.isFullCode())
                .codeExtent(src.getCodeExtent())
                .sourceEvidence(src.getSourceEvidence())
                .methodBlock(src.getMethodBlock())
                .index(src.getIndex())
                .build();
    }
}
