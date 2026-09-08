package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.analysis.AnalysisResult;

/**
 * 扫描编排 → 引擎运行记录 的端口（微服务改造 M1 批次六前置解耦）。
 *
 * <p>背景：ScanPipelineWorker 原直接依赖 {@code analysis.AnalysisRunService}，
 * 而后者与 5 个引擎本体同包互依且当前被并行修改占用，无法随 scan 域平移。
 * scan 域（迁入 backend-scan-orch 模块）只用到 complete() 一个方法，故收敛为
 * 本端口；实现留在 backend（AnalysisRunPortAdapter 转发），运行时由 Spring 注入——
 * 这是标准的依赖倒置装配：接口随消费方模块，实现留提供方模块。
 *
 * <p>start/fail/cancel/timeout 等生命周期方法只被引擎侧调用（引擎与
 * AnalysisRunService 同留 backend），不进本端口。
 */
public interface AnalysisRunPort {

    /** 引擎运行终态落库（转发 {@code AnalysisRunService#complete}）。 */
    void complete(AnalysisResult result);
}
