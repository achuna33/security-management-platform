package com.codeaudit.code_audit_backend.audit.cpg.taintv2;

import com.codeaudit.code_audit_backend.analysis.chain.graph.CallGraphAdjacency;
import com.codeaudit.code_audit_backend.audit.cpg.CPGFlowService;
import com.codeaudit.code_audit_backend.audit.cpg.CPGGraph;
import com.codeaudit.code_audit_backend.scan.ScanStageExecutorService;
import com.codeaudit.code_audit_backend.service.ClassDecompileCacheService;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 跨扫描污染回归（2026-10 修复）：
 * 1. hop memo 键必须含本跳源码内容指纹——改码重扫（方法名不变、代码内容变）
 *    不得命中改码前的旧 CPG；同内容重复跳仍应命中 memo（性能语义保留）。
 * 2. 原缺陷：memoKey 只有方法名（entryName），注释声称"内容寻址"但代码内容不参与键，
 *    改码重扫会用旧代码的图做污点分析。
 */
class StainTrackingEngineV2HopMemoTest {

    @Test
    void hopMemoKeyChangesWhenCodeContentChanges() {
        String before = StainTrackingEngineV2.hopMemoKey(7, "v2",
                "com.a.Controller.entry", "com.a.Service.query", null,
                null, null, "class Service { void query(String q) { stmt.execute(q); } }");
        String after = StainTrackingEngineV2.hopMemoKey(7, "v2",
                "com.a.Controller.entry", "com.a.Service.query", null,
                null, null, "class Service { void query(String q) { stmt.execute(safe(q)); } }");

        assertNotEquals(before, after, "代码内容变化后 memo 键必须变化（改码重扫不得复用旧 CPG）");
    }

    @Test
    void hopMemoKeyStableForSameCodeContent() {
        String code = "class Service { void query(String q) { stmt.execute(q); } }";
        String first = StainTrackingEngineV2.hopMemoKey(7, "v2",
                "com.a.Controller.entry", "com.a.Service.query", null,
                null, null, code);
        String second = StainTrackingEngineV2.hopMemoKey(7, "v2",
                "com.a.Controller.entry", "com.a.Service.query", null,
                null, null, code);

        assertEquals(first, second, "同内容重复跳应命中 memo（TODO-148 性能语义保留）");
    }

    @Test
    void changedCodeMissesMemoAndRebuildsCpg() {
        CPGFlowService cpgFlowService = mock(CPGFlowService.class);
        StainTrackingEngineV2 engine = newEngine(cpgFlowService);
        CPGGraph stale = mock(CPGGraph.class);
        CPGGraph fresh = mock(CPGGraph.class);
        when(cpgFlowService.buildAndSaveFlowGraphFull(any(), any(Long.class), anyString(),
                anyString(), anyString(), any(), any()))
                .thenReturn(stale)
                .thenReturn(fresh);
        TaintHopOptions hopOptions = TaintHopOptions.v1Fallback(null);

        // 第一次跳：miss → 计算（旧代码的图）
        CPGGraph first = invokeMemo(engine, "class Service { void query(String q) { stmt.execute(q); } }", hopOptions);
        // 同代码重复跳：hit → 复用（不重建）
        CPGGraph cached = invokeMemo(engine, "class Service { void query(String q) { stmt.execute(q); } }", hopOptions);
        // 改码重扫（方法名不变、内容变）：必须 miss → 重建新图
        CPGGraph rebuilt = invokeMemo(engine, "class Service { void query(String q) { stmt.execute(safe(q)); } }", hopOptions);

        assertSame(stale, first);
        assertSame(stale, cached, "同内容应命中 memo");
        assertSame(fresh, rebuilt, "改码后必须重新构建，不得复用旧 CPG");
        verify(cpgFlowService, times(2)).buildAndSaveFlowGraphFull(any(), any(Long.class), anyString(),
                anyString(), anyString(), any(), any());
    }

    private static StainTrackingEngineV2 newEngine(CPGFlowService cpgFlowService) {
        TaintTrackingProperties properties = new TaintTrackingProperties();
        StainTrackingEngineV2 engine = new StainTrackingEngineV2(
                mock(ProjectConfigService.class),
                cpgFlowService,
                properties,
                mock(ClassDecompileCacheService.class),
                mock(ScanStageExecutorService.class),
                mock(CallGraphAdjacency.class));
        ReflectionTestUtils.setField(engine, "uploadFilePath", "/tmp");
        return engine;
    }

    @SuppressWarnings("unchecked")
    private static CPGGraph invokeMemo(StainTrackingEngineV2 engine, String fullCode,
                                       TaintHopOptions hopOptions) {
        return (CPGGraph) ReflectionTestUtils.invokeMethod(engine, "memoizedHopResult",
                null, fullCode, 7, "com.a.Controller.entry", "com.a.Service.query",
                null, hopOptions, "v2", null);
    }
}
