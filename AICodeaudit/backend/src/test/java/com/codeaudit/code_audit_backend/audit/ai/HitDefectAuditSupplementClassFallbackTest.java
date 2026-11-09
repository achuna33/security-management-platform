package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.audit.ai.codestore.SupplementSourceRouter;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;

/**
 * TODO-150（AVUL-SAST-00016630）：补码取码管线的三类修复——
 * ① 类 FQN 点名被帧匹配劫持到无代码帧时回退整类源码；
 * ② 方法块提取失败（嵌套 jar 反编译 AST 失败）回退整类源码而非「未找到」终局；
 * ③ miss 不再预登记 supplementedSignatures（防下轮假触发「此前已提供过完整代码」）。
 */
@ExtendWith(MockitoExtension.class)
class HitDefectAuditSupplementClassFallbackTest {

    private static final String SIG = "org.example.Foo.bar()V";
    private static final String CLASS_FQN = "org.example.Foo";
    private static final String CLASS_SOURCE = "public class Foo { void bar() { danger(); } }";

    @Mock
    private SupplementSourceRouter supplementSourceRouter;
    @Mock
    private ProjectArchiveSession archiveSession;

    private HitDefectAuditOrchestrator orchestrator() {
        return new HitDefectAuditOrchestrator(
                null, null, new CallChainCodeExtractor(),
                null, null, null, null, null, null, null, null, null,
                supplementSourceRouter,
                null, null, null, null, null, null, null, null, null, null, null, null, null, null);
    }

    private static CallChainAuditContext contextWithFooFrame() {
        return CallChainAuditContext.builder()
                .defectId(1L)
                // 可变列表：成功路径 applyMethodBlockToFrame 会原地替换帧（singletonList 会 UOE）
                .chainFrames(new java.util.ArrayList<>(Collections.singletonList(CallChainFrame.builder()
                        .logicalSignature(SIG)
                        .className(CLASS_FQN)
                        .methodName("bar")
                        .index(0)
                        .build())))
                .build();
    }

    private static AiAuditAnswerParser.ParsedAiAnswer parsedRequesting(String... methods) {
        return new AiAuditAnswerParser.ParsedAiAnswer("", null, null, null, null, null, null, null,
                "processing", null, true, null,
                java.util.Arrays.asList(methods), false, Collections.emptyList());
    }

    private String resolve(CallChainAuditContext ctx, AiAuditAnswerParser.ParsedAiAnswer parsed,
                           Set<String> signatures, Map<String, Object> stats) {
        return ReflectionTestUtils.invokeMethod(orchestrator(), "resolveSupplementChunks",
                1L, ctx, archiveSession, parsed, signatures, stats);
    }

    @Test
    void classFqnPointingAtCodelessFrameFallsBackToWholeClassSource() {
        when(archiveSession.loadClassSource(CLASS_FQN)).thenReturn(
                new ProjectArchiveSession.TextResourceResult("org/example/Foo.class", CLASS_SOURCE));
        Set<String> signatures = new HashSet<String>();
        Map<String, Object> stats = new HashMap<String, Object>();

        String chunk = resolve(contextWithFooFrame(), parsedRequesting(CLASS_FQN), signatures, stats);

        // 类 FQN 点名命中无码帧：整类源码回传（而非「未找到」），stats 记 classHit
        assertTrue(chunk != null && chunk.contains(CLASS_SOURCE));
        assertTrue(chunk.contains(CLASS_FQN));
        assertEquals(1, stats.get("classHit"));
        assertTrue(signatures.contains("class:" + CLASS_FQN));
    }

    @Test
    void methodBlockFailureFallsBackToWholeClassSource() {
        when(supplementSourceRouter.loadMethodBlock(any(Long.class), any(ProjectArchiveSession.class),
                eq(SIG), eq(CLASS_FQN))).thenReturn(null);
        when(archiveSession.loadClassSource(CLASS_FQN)).thenReturn(
                new ProjectArchiveSession.TextResourceResult("org/example/Foo.class", CLASS_SOURCE));
        Set<String> signatures = new HashSet<String>();
        Map<String, Object> stats = new HashMap<String, Object>();

        String chunk = resolve(contextWithFooFrame(), parsedRequesting(SIG), signatures, stats);

        assertTrue(chunk != null && chunk.contains(CLASS_SOURCE));
        assertEquals(1, stats.get("classHit"));
        assertTrue(signatures.contains("class:" + CLASS_FQN));
    }

    @Test
    void missDoesNotPolluteSupplementedSignaturesForHonestRerequest() {
        when(supplementSourceRouter.loadMethodBlock(any(Long.class), any(ProjectArchiveSession.class),
                anyString(), anyString())).thenReturn(null);
        when(archiveSession.loadClassSource(anyString())).thenReturn(null);
        Set<String> signatures = new HashSet<String>();
        Map<String, Object> stats = new HashMap<String, Object>();

        String first = resolve(contextWithFooFrame(), parsedRequesting(SIG), signatures, stats);

        // 整链未取到：如实回「未找到」通知，且 sig 不进已补集合（否则下轮假触发
        // 「此前已提供过完整代码」——16630 模型被拒绁码的直接根因）
        assertTrue(first != null && first.contains("未在项目代码包中找到"));
        assertFalse(signatures.contains(SIG));
        assertEquals(1, stats.get("miss"));

        // 模型下轮重索要同一方法：仍是未找到通知，而不是 DUPLICATE 引导
        String second = resolve(contextWithFooFrame(), parsedRequesting(SIG), signatures,
                new HashMap<String, Object>());
        assertTrue(second != null && second.contains("未在项目代码包中找到"));
        assertFalse(second.contains("此前已提供过完整代码"));
    }

    @Test
    void successfulMethodSendStillMarksSignatureOnce() {
        when(supplementSourceRouter.loadMethodBlock(any(Long.class), any(ProjectArchiveSession.class),
                eq(SIG), eq(CLASS_FQN))).thenReturn("void bar() { danger(); }");
        Set<String> signatures = new HashSet<String>();
        Map<String, Object> stats = new HashMap<String, Object>();

        String chunk = resolve(contextWithFooFrame(), parsedRequesting(SIG), signatures, stats);

        // 真正发码才记账：sig 进集合、stats 记 methodHit
        assertTrue(chunk != null && chunk.contains("void bar()"));
        assertTrue(signatures.contains(SIG));
        assertEquals(1, stats.get("methodHit"));
    }
}
