package com.codeaudit.code_audit_backend.audit.ai;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CallChainSendModeSelectorTest {

    private CallChainSendModeSelector selector;

    @BeforeEach
    void setUp() {
        selector = new CallChainSendModeSelector();
        ReflectionTestUtils.setField(selector, "sendModeConfig", "auto");
        ReflectionTestUtils.setField(selector, "frameThreshold", 8);
        ReflectionTestUtils.setField(selector, "codeCharsThreshold", 36000);
        ReflectionTestUtils.setField(selector, "promptCharsThreshold", 40000);
        ReflectionTestUtils.setField(selector, "segmentBatchSize", 3);
        ReflectionTestUtils.setField(selector, "sinkNeighborFrames", 2);
    }

    @Test
    void autoSelectsFullOnceForShortChain() {
        CallChainAuditContext ctx = contextWithFrames(4, 500);
        CallChainSendPlan plan = selector.plan(ctx);
        assertEquals(CallChainSendMode.FULL_ONCE, plan.getMode());
        assertEquals(1, plan.batchCount());
    }

    @Test
    void autoSelectsSegmentedWhenFramesExceedThreshold() {
        CallChainAuditContext ctx = contextWithFrames(10, 800);
        CallChainSendPlan plan = selector.plan(ctx);
        assertEquals(CallChainSendMode.SEGMENTED, plan.getMode());
        assertTrue(plan.batchCount() >= 2);
        // 首批含入口+sink+邻近
        assertTrue(plan.batchAt(0).size() >= 2);
    }

    @Test
    void forcedFullOnceIgnoresThresholds() {
        ReflectionTestUtils.setField(selector, "sendModeConfig", "full_once");
        CallChainAuditContext ctx = contextWithFrames(20, 2000);
        CallChainSendPlan plan = selector.plan(ctx);
        assertEquals(CallChainSendMode.FULL_ONCE, plan.getMode());
    }

    @Test
    void segmentedBatchesCoverCriticalThenMiddle() {
        List<List<CallChainFrame>> batches = selector.buildSegmentedBatches(frames(9, 100));
        assertTrue(batches.size() >= 2);
        List<CallChainFrame> first = batches.get(0);
        boolean hasSink = false;
        boolean hasSource = false;
        for (CallChainFrame f : first) {
            if (f.getRole() == CallChainFrame.FrameRole.SINK) {
                hasSink = true;
            }
            if (f.getRole() == CallChainFrame.FrameRole.SOURCE) {
                hasSource = true;
            }
        }
        assertTrue(hasSink);
        assertTrue(hasSource);
    }

    private static CallChainAuditContext contextWithFrames(int n, int codePerFrame) {
        List<CallChainFrame> chain = frames(n, codePerFrame);
        StringBuilder blocks = new StringBuilder();
        for (CallChainFrame f : chain) {
            blocks.append(f.getMethodBlock());
        }
        return CallChainAuditContext.builder()
                .defectId(1L)
                .chainFrames(chain)
                .frames(chain)
                .codeBlocks(blocks.toString())
                .promptCharCount(blocks.length())
                .build();
    }

    private static List<CallChainFrame> frames(int n, int codePerFrame) {
        List<CallChainFrame> list = new ArrayList<CallChainFrame>();
        String code = repeat('x', codePerFrame);
        for (int i = 0; i < n; i++) {
            CallChainFrame.FrameRole role = CallChainFrame.FrameRole.INTERMEDIATE;
            if (i == 0) {
                role = CallChainFrame.FrameRole.SOURCE;
            } else if (i == n - 1) {
                role = CallChainFrame.FrameRole.SINK;
            }
            list.add(CallChainFrame.builder()
                    .index(i)
                    .logicalSignature("c.M" + i + "()V")
                    .className("c")
                    .methodName("M" + i)
                    .role(role)
                    .codeSource(CallChainFrame.CodeSource.PROJECT)
                    .fullCode(true)
                    .methodBlock(code)
                    .build());
        }
        return list;
    }

    private static String repeat(char c, int n) {
        StringBuilder sb = new StringBuilder(n);
        for (int i = 0; i < n; i++) {
            sb.append(c);
        }
        return sb.toString();
    }
}
