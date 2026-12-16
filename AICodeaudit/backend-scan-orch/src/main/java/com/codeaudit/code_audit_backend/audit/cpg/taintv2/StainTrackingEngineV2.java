package com.codeaudit.code_audit_backend.audit.cpg.taintv2;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.chain.graph.CallGraphAdjacency;
import com.codeaudit.code_audit_backend.audit.callchain.CallsPathQueryBuilder;
import com.codeaudit.code_audit_backend.audit.cpg.CPGFlowService;
import com.codeaudit.code_audit_backend.audit.cpg.CPGGraph;
import com.codeaudit.code_audit_backend.audit.cpg.taint.ChainTrace;
import com.codeaudit.code_audit_backend.audit.cpg.taint.EvidenceAggregator;
import com.codeaudit.code_audit_backend.audit.cpg.taint.PrivateMethodReachabilityProver;
import com.codeaudit.code_audit_backend.audit.cpg.taint.ReachabilityProof;
import com.codeaudit.code_audit_backend.audit.cpg.taint.SinkMatcher;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintArtifactSession;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintBindingCause;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintChainParallelExecutor;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintConfidencePolicy;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintEvidenceVerdictPolicy;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintFindingKeys;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintSinkArgumentPolicy;
import com.codeaudit.code_audit_backend.audit.cpg.taint.SingleMethodTaintAnalyzer;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintSinkSpec;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintTrackingReport;
import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.neo4j.MethodNeo4jIds;
import com.codeaudit.code_audit_backend.scan.ScanStageExecutorService;
import com.codeaudit.code_audit_backend.service.ClassDecompileCacheService;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * 污点追踪引擎（2026-09 整合后为唯一引擎，原 V1 StainTrackingEngine 已删除）。
 *
 * <p>除结构化判定（PROVEN/CANDIDATE/...）外，逐链产出 {@link ChainTrace} 传播轨迹，
 * 由 {@link TaintConfidencePolicy} 聚合为漏洞可信度（confidence_score）。</p>
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class StainTrackingEngineV2 {

    private final ProjectConfigService projectConfigService;
    private final CPGFlowService cpgFlowService;
    private final TaintTrackingProperties taintTrackingProperties;
    private final ClassDecompileCacheService classDecompileCacheService;
    private final ScanStageExecutorService scanStageExecutorService;
    /** TODO-194：可达性证明的图入边查询缝（Neo4j 实现；测试可注入内存实现）。 */
    private final CallGraphAdjacency callGraphAdjacency;

    @Value("${uploadFilePath}")
    private String uploadFilePath;

    public Map<String, Boolean> parse(int projectId, Map<Long, List<Map<String, Object>>> relationships)
            throws IOException {
        return parseDetailed(projectId, relationships).getLegacyVerdicts();
    }

    public TaintTrackingReport parseDetailed(int projectId,
                                             Map<Long, List<Map<String, Object>>> relationships)
            throws IOException {
        return parseDetailed(projectId, relationships, null);
    }

    /** P0/TODO-147：带链级进度回调的版本（listener 可空；每完成一条链触发一次，实现方自行节流）。 */
    public TaintTrackingReport parseDetailed(int projectId,
                                             Map<Long, List<Map<String, Object>>> relationships,
                                             TaintChainParallelExecutor.ChainProgressListener progressListener)
            throws IOException {
        log.info("污点追踪开始，projectId={} parallelism={}",
                projectId, taintTrackingProperties.resolvedParallelism());

        ProjectConfigDTO projectConfigDTO = projectConfigService.getProjectConfigByProjectId(Long.valueOf(projectId));
        if (projectConfigDTO == null) {
            log.error("projectConfigDTO 为空，projectId={}，跳过污点追踪", projectId);
            return TaintTrackingReport.degraded("项目配置缺失，无法执行污点追踪");
        }
        String filename = projectConfigDTO.getFileUuid();
        if (filename == null || filename.isEmpty()) {
            log.error("fileUuid 为空，projectId={}，跳过污点追踪", projectId);
            return TaintTrackingReport.degraded("上传制品缺失，无法执行污点追踪");
        }

        List<ChainWork> works = collectChainWorks(projectId, relationships);
        try (TaintArtifactSession artifactSession = TaintArtifactSession.open(
                uploadFilePath, filename, classDecompileCacheService,
                taintTrackingProperties.getParseInflightCharsBudget())) {
            // P1/TODO-147：假链剪枝——末跳方法体级保守门（全参强制污点仍不可达才剪；
            // 不确定一律保留）。公共 Sink 反向枚举的假链风暴由此前置裁掉，
            // 污点走查与证据落库的体量同时下降。
            java.util.Set<String> prunedQualifiedKeys = java.util.Collections.emptySet();
            if (taintTrackingProperties.isFakeChainPruningEnabled() && !works.isEmpty()) {
                PruningOutcome pruning = applyFakeChainPruning(works, artifactSession);
                works = pruning.keptWorks;
                prunedQualifiedKeys = pruning.prunedQualifiedKeys;
            }
            // H3 修复：超时标志透出给链任务 —— 超时后残余任务不得再写非线程安全的 resultRow
            final AtomicBoolean timeoutFlag = new AtomicBoolean(false);
            // TODO-137 S2：派发前并行预热（开关默认关）；幂等，未热类由链内加载兜底（S1 已使其并行）
            if (taintTrackingProperties.isParsePrefetchEnabled() && !works.isEmpty()) {
                prefetchClassSources(artifactSession, works);
            }
            List<TaintChainParallelExecutor.DetailedChainTracker> tasks =
                    new ArrayList<TaintChainParallelExecutor.DetailedChainTracker>();
            for (final ChainWork work : works) {
                tasks.add(new TaintChainParallelExecutor.DetailedChainTracker() {
                    @Override
                    public void track(TaintArtifactSession session,
                                      Map<String, Boolean> legacyVerdicts,
                                      Map<String, FindingVerdict> verdicts,
                                      Map<String, String> reasons,
                                      Map<String, TaintConfidencePolicy.ChainTraceSummary> traceSummaries)
                            throws Exception {
                        trackSingleResult(work, session, legacyVerdicts, verdicts, reasons, traceSummaries,
                                timeoutFlag);
                    }
                });
            }
            // TODO-137 §6.1：链并行度按链数自适应（数量档；关闭回退固定 resolvedParallelism()）
            int chainParallelism = taintTrackingProperties.isParseAdaptiveEnabled()
                    ? new AdaptiveParseParallelism(taintTrackingProperties,
                            AdaptiveParseParallelism.heapSampler())
                            .resolve(works.size(), AdaptiveParseParallelism.DEFAULT_AVG_ITEM_CHARS)
                    : taintTrackingProperties.resolvedParallelism();
            TaintTrackingReport result = TaintChainParallelExecutor.runDetailed(
                    tasks, artifactSession, chainParallelism, scanStageExecutorService,
                    timeoutFlag, progressListener);
            if (!prunedQualifiedKeys.isEmpty()) {
                result = result.withPrunedKeys(prunedQualifiedKeys);
            }
            // TODO-194：私有方法可达性证明——开放态（CANDIDATE/INCONCLUSIVE）+ 假设源降级的链，
            // 根方法四事实证明成立则签发证明；落库侧据此终局 NOT_REACHABLE（不进 AI 审计）
            result = applyReachabilityProving(result, works, artifactSession, prunedQualifiedKeys);
            log.info("污点追踪完成，共 {} 条结果", result.getLegacyVerdicts().size());
            log.info("event=taint.hop-memo hits={} misses={} entries={}",
                    hopMemoHits.get(), hopMemoMisses.get(), hopResultMemo.size());
            logTaintBindingCauseSummary(projectId, result);
            return result;
        } catch (java.util.zip.ZipException ze) {
            log.error("无法打开压缩包 {}：{}", filename, ze.getMessage());
            return TaintTrackingReport.degraded("上传制品无法打开: " + safeMessage(ze));
        } catch (Exception e) {
            if (e instanceof IOException) {
                throw (IOException) e;
            }
            throw new IOException("方案2 污点追踪失败: " + e.getMessage(), e);
        }
    }

    /** P1/TODO-147 剪枝结果：保留链 + 被剪链的 qualified key（同键仍有存活链时不计入）。 */
    private static final class PruningOutcome {
        final List<ChainWork> keptWorks;
        final java.util.Set<String> prunedQualifiedKeys;

        PruningOutcome(List<ChainWork> keptWorks, java.util.Set<String> prunedQualifiedKeys) {
            this.keptWorks = keptWorks;
            this.prunedQualifiedKeys = prunedQualifiedKeys;
        }
    }

    /**
     * TODO-194：引擎收尾可达性证明批处理。触发面 = 判定 CANDIDATE/INCONCLUSIVE 且降级原因含
     * {@code ASSUMED_SOURCE_ALL_PARAMS} 的 finding（根方法无真实污点源的签名形态）；
     * 同一根方法跨规则/跨链只证明一次（含负缓存）。四事实任一失败/未知即不产出（保守，
     * 维持原判定）。被假链剪枝裁掉的键跳过（落库侧先行跳过，证明无意义）。
     */
    private TaintTrackingReport applyReachabilityProving(TaintTrackingReport report,
                                                         List<ChainWork> works,
                                                         TaintArtifactSession artifactSession,
                                                         java.util.Set<String> prunedQualifiedKeys) {
        if (report == null || works == null || works.isEmpty()
                || !taintTrackingProperties.isReachabilityProverEnabled()) {
            return report;
        }
        PrivateMethodReachabilityProver prover = new PrivateMethodReachabilityProver(callGraphAdjacency);
        Map<String, Map<String, Object>> proofs = new HashMap<String, Map<String, Object>>();
        // 根方法 → 证明（null = 已证不可证明，负缓存防同根重跑）
        Map<String, ReachabilityProof> proofByRoot = new HashMap<String, ReachabilityProof>();
        for (ChainWork work : works) {
            if (work == null || work.stainClassTrack == null || work.stainClassTrack.isEmpty()) {
                continue;
            }
            String qualifiedKey = TaintFindingKeys.qualified(work.ruleId, work.vulnKey);
            if (proofs.containsKey(qualifiedKey)
                    || (prunedQualifiedKeys != null && prunedQualifiedKeys.contains(qualifiedKey))) {
                continue;
            }
            FindingVerdict verdict = report.lookupVerdict(work.ruleId,
                    java.util.Collections.singletonList(work.vulnKey));
            String reason = report.lookupReason(work.ruleId, work.vulnKey);
            if (!PrivateMethodReachabilityProver.shouldAttempt(verdict, reason)) {
                continue;
            }
            String rootLogicalId = work.stainClassTrack.get(0);
            if (!proofByRoot.containsKey(rootLogicalId)) {
                ReachabilityProof candidate = null;
                try {
                    candidate = prover.prove(rootLogicalId, artifactSession);
                } catch (Exception proveError) {
                    log.warn("可达性证明异常（不阻断，维持原判定）root={}: {}",
                            rootLogicalId, safeMessage(proveError));
                }
                proofByRoot.put(rootLogicalId, candidate);
            }
            ReachabilityProof proof = proofByRoot.get(rootLogicalId);
            if (proof != null) {
                proofs.put(qualifiedKey, proof.toMap());
                log.info("event=taint.reachability-proven method={} finding={} verdict={}",
                        rootLogicalId, qualifiedKey, verdict);
            }
        }
        if (proofs.isEmpty()) {
            return report;
        }
        log.info("event=taint.reachability-proving provenFindings={} distinctRoots={}",
                proofs.size(), proofByRoot.size());
        return report.withReachabilityProofs(proofs);
    }

    /**
     * P1/TODO-147：末跳假链剪枝。按 (sinkPattern, 末跳 track 项) 去重后经
     * {@link SingleMethodTaintAnalyzer#gateLastHop} 判定（全参强制污点仍不可达才剪），
     * 判定键预算 {@code fakeChainPruningMethodBudget} 封顶（超出部分一律保留）；
     * 解析/判定并行跑 PARSE 池（与预热同约束：调用线程驱动，不嵌套 SAST_RULE 池）。
     * 剪枝只裁链不裁键语义：同一 vulnKey 只要有任一存活链，不标记剪枝（落库侧据此跳过整 finding）。
     */
    private PruningOutcome applyFakeChainPruning(List<ChainWork> works, TaintArtifactSession artifactSession) {
        long start = System.currentTimeMillis();
        int budget = Math.max(0, taintTrackingProperties.getFakeChainPruningMethodBudget());
        // gateKey → (末跳 entry, sinkSpec, fqn)，预算内首见登记
        Map<String, String> entryByKey = new java.util.LinkedHashMap<String, String>();
        Map<String, TaintSinkSpec> specByKey = new HashMap<String, TaintSinkSpec>();
        Map<String, String> fqnByKey = new HashMap<String, String>();
        for (ChainWork work : works) {
            if (work == null || work.chainIncomplete || work.sinkSpec == null
                    || work.stainClassTrack == null || work.stainClassTrack.isEmpty()) {
                continue;
            }
            String lastEntry = work.stainClassTrack.get(work.stainClassTrack.size() - 1);
            String gateKey = work.sinkSpec.getSinkPattern() + "|" + lastEntry;
            if (entryByKey.containsKey(gateKey) || entryByKey.size() >= budget) {
                continue;
            }
            entryByKey.put(gateKey, lastEntry);
            specByKey.put(gateKey, work.sinkSpec);
            fqnByKey.put(gateKey, TaintArtifactSession.fqnOfMethodEntry(lastEntry));
        }

        // 并行加载 + 判定（失败键 = KEEP）
        final Map<String, SingleMethodTaintAnalyzer.LastHopGateDecision> decisions =
                new java.util.concurrent.ConcurrentHashMap<String, SingleMethodTaintAnalyzer.LastHopGateDecision>();
        if (!entryByKey.isEmpty()) {
            List<Runnable> gateTasks = new ArrayList<Runnable>(entryByKey.size());
            for (final Map.Entry<String, String> gateEntry : entryByKey.entrySet()) {
                final String gateKey = gateEntry.getKey();
                final String lastEntry = gateEntry.getValue();
                final String fqn = fqnByKey.get(gateKey);
                final TaintSinkSpec sinkSpec = specByKey.get(gateKey);
                gateTasks.add(new Runnable() {
                    @Override
                    public void run() {
                        try {
                            if (fqn == null) {
                                decisions.put(gateKey, SingleMethodTaintAnalyzer.LastHopGateDecision.KEEP);
                                return;
                            }
                            TaintArtifactSession.ClassSource source = artifactSession.loadForMethodEntry(fqn);
                            decisions.put(gateKey, source == null
                                    ? SingleMethodTaintAnalyzer.LastHopGateDecision.KEEP
                                    : SingleMethodTaintAnalyzer.gateLastHop(
                                            source.parseResult, source.fullCode, lastEntry, sinkSpec));
                        } catch (Exception gateFailure) {
                            decisions.put(gateKey, SingleMethodTaintAnalyzer.LastHopGateDecision.KEEP);
                        }
                    }
                });
            }
            try {
                scanStageExecutorService.invokeAll(ScanStageExecutorService.Stage.PARSE, gateTasks,
                        taintTrackingProperties.resolvedParallelism(), 300, java.util.concurrent.TimeUnit.SECONDS);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
            }
        }

        // 应用：PRUNABLE 的 work 剔除；同 vulnKey 存活判定
        List<ChainWork> kept = new ArrayList<ChainWork>(works.size());
        Map<String, Boolean> keyAlive = new HashMap<String, Boolean>();
        java.util.Set<ChainWork> keptSet = java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<ChainWork, Boolean>());
        for (ChainWork work : works) {
            boolean prunable = work != null && !work.chainIncomplete && work.sinkSpec != null
                    && work.stainClassTrack != null && !work.stainClassTrack.isEmpty()
                    && decisions.get(work.sinkSpec.getSinkPattern() + "|"
                            + work.stainClassTrack.get(work.stainClassTrack.size() - 1))
                            == SingleMethodTaintAnalyzer.LastHopGateDecision.PRUNABLE;
            if (prunable) {
                continue;
            }
            kept.add(work);
            keptSet.add(work);
            if (work != null && work.vulnKey != null) {
                keyAlive.put(TaintFindingKeys.qualified(work.ruleId, work.vulnKey), Boolean.TRUE);
            }
        }
        java.util.Set<String> prunedQualifiedKeys = new java.util.LinkedHashSet<String>();
        int prunedCount = 0;
        for (ChainWork work : works) {
            if (work == null || work.vulnKey == null || keptSet.contains(work)) {
                continue;
            }
            prunedCount++;
            String qualified = TaintFindingKeys.qualified(work.ruleId, work.vulnKey);
            if (!Boolean.TRUE.equals(keyAlive.get(qualified))) {
                prunedQualifiedKeys.add(qualified);
            }
        }
        if (prunedCount > 0) {
            log.info("event=taint.fake-chain-pruning total={} kept={} pruned={} distinctGates={} elapsedMs={}",
                    works.size(), kept.size(), prunedCount, entryByKey.size(),
                    System.currentTimeMillis() - start);
        }
        return new PruningOutcome(kept, prunedQualifiedKeys);
    }

    /**
     * Phase A：扫描级污点绑定断因分布（每次扫描一行 INFO 日志），
     * 用于持续度量跨跳绑定加强的效果与剩余瓶颈。
     */
    private static void logTaintBindingCauseSummary(int projectId, TaintTrackingReport report) {
        if (report == null || report.getTraceSummaries().isEmpty()) {
            return;
        }
        Map<String, Integer> causes = new TreeMap<String, Integer>();
        int chains = 0;
        for (TaintConfidencePolicy.ChainTraceSummary summary : report.getTraceSummaries().values()) {
            chains += summary.getTotalChains();
            for (Map.Entry<String, Integer> entry : summary.getBindingCauseCounts().entrySet()) {
                Integer previous = causes.get(entry.getKey());
                causes.put(entry.getKey(), previous == null ? entry.getValue()
                        : Integer.valueOf(previous.intValue() + entry.getValue().intValue()));
            }
        }
        log.info("event=taint.binding-causes projectId={} chains={} causes={}", projectId, chains, causes);
    }

    /**
     * TODO-137 S2：派发前按 FQN 集合分批并行预热 cacheByFqn。FQN 提取与
     * loadForMethodEntry 同口径（fqnOfMethodEntry，禁止第二份实现）。设计约束（方案 §5.5）：
     * 预热由调用方线程在链派发前驱动，绝不在 SAST_RULE 池任务内向 PARSE 池提交并同步等待。
     */
    private void prefetchClassSources(TaintArtifactSession session, List<ChainWork> works) {
        Set<String> fqns = new LinkedHashSet<String>();
        for (ChainWork work : works) {
            for (String entry : work.stainClassTrack) {
                String fqn = TaintArtifactSession.fqnOfMethodEntry(entry);
                if (fqn != null) {
                    fqns.add(fqn);
                }
            }
        }
        if (fqns.isEmpty()) {
            return;
        }

        AdaptiveParseParallelism adaptive = new AdaptiveParseParallelism(
                taintTrackingProperties, AdaptiveParseParallelism.heapSampler());
        boolean adaptiveEnabled = taintTrackingProperties.isParseAdaptiveEnabled();
        int parallelism = adaptiveEnabled
                ? adaptive.resolveInitial(fqns.size())
                : adaptive.fallback();
        long budgetChars = taintTrackingProperties.getParsePrefetchMaxSourceChars();
        long batchTimeoutSeconds = Math.max(1, taintTrackingProperties.getParsePrefetchBatchTimeoutSeconds());

        List<String> pending = new ArrayList<String>(fqns);
        int cursor = 0;
        int batches = 0;
        long loadedChars = 0L;
        boolean budgetExhausted = false;
        boolean aborted = false;
        while (cursor < pending.size() && !budgetExhausted && !aborted) {
            int batchSize = Math.max(1, parallelism * 2);
            int end = Math.min(cursor + batchSize, pending.size());
            final List<String> batch = pending.subList(cursor, end);
            final AtomicLong batchChars = new AtomicLong();
            List<Runnable> tasks = new ArrayList<Runnable>(batch.size());
            for (final String fqn : batch) {
                tasks.add(new Runnable() {
                    @Override
                    public void run() {
                        try {
                            TaintArtifactSession.ClassSource source = session.loadForMethodEntry(fqn);
                            if (source != null) {
                                batchChars.addAndGet(source.fullCode.length());
                            }
                        } catch (Exception loadFailure) {
                            // 预热失败不阻断：该类由链内加载兜底重试
                            log.warn("预热加载失败（链内将兜底重试）：{}", fqn);
                        }
                    }
                });
            }
            boolean completed;
            try {
                completed = scanStageExecutorService.invokeAll(
                        ScanStageExecutorService.Stage.PARSE, tasks, parallelism,
                        batchTimeoutSeconds, TimeUnit.SECONDS);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                aborted = true;
                break;
            }
            batches++;
            cursor = end;
            loadedChars += batchChars.get();
            if (!completed) {
                aborted = true;
            } else if (loadedChars > budgetChars) {
                budgetExhausted = true;
            } else if (adaptiveEnabled) {
                long observedAvg = Math.max(1, batchChars.get() / Math.max(1, batch.size()));
                parallelism = adaptive.nextBatch(pending.size() - cursor, observedAvg);
            }
        }
        log.info("event=taint.parse-prefetch fqns={} batches={} prefetched={} loadedChars={} "
                        + "budgetExhausted={} aborted={}",
                fqns.size(), batches, cursor, loadedChars, budgetExhausted, aborted);
    }

    public Map<String, Object> diagnoseChain(int projectId, List<String> stainClassTrack) throws IOException {
        Map<String, Object> diagnostics = new HashMap<String, Object>();
        diagnostics.put("version", "V2");
        if (stainClassTrack == null || stainClassTrack.size() <= 1) {
            diagnostics.put("status", "CHAIN_TOO_SHORT");
            diagnostics.put("message", "污点逐跳诊断需要至少两个调用链节点。");
            return diagnostics;
        }

        ProjectConfigDTO projectConfigDTO = projectConfigService.getProjectConfigByProjectId(Long.valueOf(projectId));
        if (projectConfigDTO == null || projectConfigDTO.getFileUuid() == null
                || projectConfigDTO.getFileUuid().isEmpty()) {
            diagnostics.put("status", "PROJECT_ARTIFACT_MISSING");
            diagnostics.put("message", "项目配置或上传制品缺失，无法执行污点逐跳诊断。");
            return diagnostics;
        }

        List<Map<String, Object>> hops = new ArrayList<Map<String, Object>>();
        diagnostics.put("chain", new ArrayList<String>(stainClassTrack));
        int totalHops = stainClassTrack.size() - 1;
        // 2026-09-05 整改：诊断与扫描同口径记账（verdict/断因/sourceKind 全量进轨迹），
        // 诊断端点输出的 confidence 与落库 confidence 对得上账
        ChainTrace diagTrace = new ChainTrace(null, "diagnostics", totalHops);
        diagTrace.setChainNodes(stainClassTrack);
        boolean entryAssumed = false;
        boolean firstHop = true;
        boolean incompleteBinding = false;
        int propagatedHops = 0;
        String lastSinkMethod = null;
        List<Integer> lastTaintedArgIndices = null;
        try (TaintArtifactSession artifactSession =
                     TaintArtifactSession.open(uploadFilePath, projectConfigDTO.getFileUuid(),
                             classDecompileCacheService, taintTrackingProperties.getParseInflightCharsBudget())) {
            CrossHopTaintState crossHopState = null;
            boolean nextHopV1Fallback = false;

            Iterator<String> iterator = stainClassTrack.iterator();
            String entryName = iterator.next();
            while (iterator.hasNext()) {
                String sign = entryName;
                String nextEntryName = iterator.next();
                Map<String, Object> hop = new HashMap<String, Object>();
                hop.put("from", sign);
                hop.put("to", nextEntryName);

                TaintArtifactSession.ClassSource classSource = artifactSession.loadForMethodEntry(sign);
                if (classSource == null) {
                    hop.put("status", "MISSING_CLASS_SOURCE");
                    hop.put("message", "找不到当前跳方法所属类源码/字节码。");
                    hops.add(hop);
                    diagTrace.recordBindingCause(TaintBindingCause.MISSING_CLASS_SOURCE.name());
                    markUnclassifiedEntryUnknown(diagTrace);
                    diagTrace.setVerdict(FindingVerdict.INCONCLUSIVE);
                    diagTrace.markBroken(hops.size() - 1);
                    diagnostics.put("status", "BROKEN");
                    diagnostics.put("brokenHopIndex", Integer.valueOf(hops.size() - 1));
                    diagnostics.put("hops", hops);
                    putDiagnosticsConfidence(diagnostics, diagTrace, propagatedHops, totalHops);
                    return diagnostics;
                }

                TaintHopOptions hopOptions;
                Set<Integer> incomingIndices;
                if (nextHopV1Fallback) {
                    // B4 对齐：诊断路径同样用 v1Fallback（保留通用净化白名单判定）
                    hopOptions = TaintHopOptions.v1Fallback(null);
                    incomingIndices = null;
                    nextHopV1Fallback = false;
                    hop.put("fallback", "V1_ALL_PARAMS");
                } else if (crossHopState == null) {
                    hopOptions = TaintHopOptions.v2ChainEntry();
                    incomingIndices = null;
                } else {
                    hopOptions = TaintHopOptions.v2(crossHopState);
                    incomingIndices = crossHopState.getTaintedParamIndices();
                    hop.put("incomingTaintedParamIndices",
                            new ArrayList<Integer>(crossHopState.getTaintedParamIndices()));
                    hop.put("incomingTaintedArgVarNames",
                            new HashMap<Integer, String>(crossHopState.getTaintedArgVarNames()));
                }

                CPGGraph hopResult = cpgFlowService.buildAndSaveFlowGraphFull(
                        classSource.parseResult,
                        Long.valueOf(projectId),
                        classSource.fullCode,
                        sign,
                        nextEntryName,
                        incomingIndices,
                        hopOptions);

                hop.put("nodeCount", Integer.valueOf(hopResult.getNodeCount()));
                hop.put("edgeCount", Integer.valueOf(hopResult.getEdgeCount()));
                hop.put("isContinue", hopResult.getIsContinue());
                hop.put("taintedArgIndices", new ArrayList<Integer>(hopResult.getTaintedArgIndices()));
                hop.put("taintedArgVarNames",
                        new HashMap<Integer, String>(hopResult.getTaintedArgVarNames()));
                // Phase A：逐跳绑定失败原因与证据层标记透出，便于定位断点
                hop.put("bindingFailCause", hopResult.getBindingFailCause().name());
                hop.put("incompleteTaintBinding", Boolean.valueOf(hopResult.isIncompleteTaintBinding()));
                hop.put("sanitizerIntercepted", Boolean.valueOf(hopResult.isSanitizerIntercepted()));
                incompleteBinding |= hopResult.isIncompleteTaintBinding();
                diagTrace.recordBindingCause(hopResult.getBindingFailCause().name());
                if (firstHop) {
                    entryAssumed = hopResult.isAssumedTaintSource();
                    diagTrace.setEntryAssumed(entryAssumed);
                    diagTrace.setSourceKind(hopResult.getSourceKind());
                    if (hopResult.getSourceCategories() != null && !hopResult.getSourceCategories().isEmpty()) {
                        diagTrace.setSourceCategories(
                                new java.util.ArrayList<String>(hopResult.getSourceCategories()));
                    }
                    firstHop = false;
                    if (hopResult.getSourceKind() != null) {
                        hop.put("sourceKind", hopResult.getSourceKind());
                    }
                    if (hopResult.getSourceCategories() != null && !hopResult.getSourceCategories().isEmpty()) {
                        hop.put("sourceCategories", new java.util.ArrayList<String>(hopResult.getSourceCategories()));
                    }
                }

                boolean isContinue = Boolean.TRUE.equals(hopResult.getIsContinue());
                if (!isContinue) {
                    hop.put("status", "TAINT_BREAK");
                    hop.put("message", "当前跳未确认污染数据流入下一跳调用。");
                    hops.add(hop);
                    // 与扫描同口径：断因感知断跳判定（引擎局限 → INCONCLUSIVE，非 NOT_REACHABLE）
                    SinkMatcher.Outcome outcome = SinkMatcher.evaluateBrokenHop(
                            entryAssumed, incompleteBinding, hopResult.isSanitizerIntercepted(),
                            iterator.hasNext() ? null : nextEntryName,
                            hopResult.getBindingFailCause());
                    diagTrace.setVerdict(outcome.getVerdict());
                    diagTrace.markBroken(hops.size() - 1);
                    diagnostics.put("status", "BROKEN");
                    diagnostics.put("brokenHopIndex", Integer.valueOf(hops.size() - 1));
                    diagnostics.put("hops", hops);
                    diagnostics.put("breakVerdict", outcome.getVerdict().name());
                    diagnostics.put("breakReason", outcome.getReason());
                    putDiagnosticsConfidence(diagnostics, diagTrace, propagatedHops, totalHops);
                    return diagnostics;
                }

                hop.put("status", "PASS");
                hops.add(hop);
                propagatedHops++;
                diagTrace.markHopPropagated();
                lastSinkMethod = nextEntryName;
                lastTaintedArgIndices = hopResult.getTaintedArgIndices();
                crossHopState = CrossHopTaintState.fromHopResult(
                        new LinkedHashSet<Integer>(hopResult.getTaintedArgIndices()),
                        hopResult.getTaintedArgVarNames(),
                        hopResult.getTaintedArgVarTypes(),
                        hopResult.getTaintedArgContainerProjections(),
                        hopResult.getTaintedFieldProjection());
                if (crossHopState.isEmpty()) {
                    crossHopState = null;
                    nextHopV1Fallback = true;
                    hop.put("nextHopFallback", "V1_ALL_PARAMS");
                }
                entryName = nextEntryName;
            }
        }

        diagnostics.put("status", "PASS");
        diagnostics.put("hops", hops);
        boolean sinkConfirmed = lastSinkMethod != null && TaintSinkArgumentPolicy.isConfirmedHit(
                lastSinkMethod, lastTaintedArgIndices);
        // 与扫描同口径收尾：零参数 Sink 模式型短路判候选；其余按证据层终判
        diagTrace.setSinkConfirmed(sinkConfirmed);
        diagTrace.setFullyPropagated(true);
        if (!sinkConfirmed && TaintSinkSpec.isZeroArgumentSignature(lastSinkMethod)) {
            diagTrace.setVerdict(FindingVerdict.CANDIDATE);
        } else {
            diagTrace.setVerdict(TaintEvidenceVerdictPolicy.resolveFinal(
                    sinkConfirmed, entryAssumed, incompleteBinding));
        }
        putDiagnosticsConfidence(diagnostics, diagTrace, propagatedHops, totalHops);
        return diagnostics;
    }

    /** 逐跳诊断输出：按单链轨迹计算可信度（0..1）与传播进度（与落库口径一致）。 */
    private static void putDiagnosticsConfidence(Map<String, Object> diagnostics,
                                                 ChainTrace trace,
                                                 int propagatedHops,
                                                 int totalHops) {
        Double confidence = TaintConfidencePolicy.resolveChainConfidence(trace);
        diagnostics.put("confidence", confidence);
        diagnostics.put("propagatedHops", Integer.valueOf(propagatedHops));
        diagnostics.put("totalHops", Integer.valueOf(totalHops));
        if (trace.getSourceKind() != null) {
            diagnostics.put("sourceKind", trace.getSourceKind());
        }
        if (!trace.getSourceCategories().isEmpty()) {
            diagnostics.put("sourceCategories", new java.util.ArrayList<String>(trace.getSourceCategories()));
        }
    }

    @SuppressWarnings("unchecked")
    private List<ChainWork> collectChainWorks(int projectId,
                                              Map<Long, List<Map<String, Object>>> relationships) {
        List<ChainWork> works = new ArrayList<ChainWork>();
        for (Map.Entry<Long, List<Map<String, Object>>> entry : relationships.entrySet()) {
            Long ruleId = entry.getKey();
            List<Map<String, Object>> results = entry.getValue();
            if (results == null) {
                continue;
            }
            for (Map<String, Object> result : results) {
                ChainWork work = buildChainWork(projectId, ruleId, result);
                if (work != null) {
                    works.add(work);
                }
            }
        }
        return works;
    }

    @SuppressWarnings("unchecked")
    private ChainWork buildChainWork(int projectId, Long ruleId, Map<String, Object> result) {
        Object relationshipObj = result.get("relationship");
        if (relationshipObj == null || !(relationshipObj instanceof String)) {
            log.warn("relationship 为空或类型不正确，跳过本条结果，ruleId={}", ruleId);
            return null;
        }
        String[] relationshipParts = ((String) relationshipObj).split("->");

        List<String> stainClassTrack = new ArrayList<String>();
        // M4 修复：链中间节点缺失时不再静默压缩链路（A→B→C 被压成 A→C 会导致跨跳参数绑定错位），
        // 标记 chainIncomplete，由 trackSingleResult 降级为 INCONCLUSIVE 并透出原因
        boolean chainIncomplete = false;
        // vulnKey 取链首节点的属性；链首指第一个真实节点（合成入口节点已剥离）
        String rootVar = null;
        int syntheticStripped = 0;
        for (String v : relationshipParts) {
            if (CallsPathQueryBuilder.isSyntheticNode(nodeProperties(result.get(v)))) {
                // 框架模型合成入口节点（framework:<modelId>:<entryId>）不是可分析的类方法：从链上剥离，
                // 以其后的真实入口为链首继续逐跳分析。此前走到 trackSingleResult 的标识格式校验，
                // 整条链按 NODE_ID_INVALID 中断（2026-11-27 靶场项目 239 漏报复盘）
                syntheticStripped++;
                continue;
            }
            if (rootVar == null) {
                rootVar = v;
            }
            Object classInfoObj = result.get(v);
            if (!(classInfoObj instanceof Map)) {
                log.warn("关系路径节点 '{}' 在 result 中不存在或类型不正确，标记链路不完整", v);
                chainIncomplete = true;
                continue;
            }
            Map<String, Object> classInfo = (Map<String, Object>) classInfoObj;
            Object propsObj = classInfo.get("properties");
            if (!(propsObj instanceof Map)) {
                chainIncomplete = true;
                continue;
            }
            Map<String, Object> props = (Map<String, Object>) propsObj;
            String classNameMethod = props.get("logicalId") != null
                    ? String.valueOf(props.get("logicalId")) : null;
            if (classNameMethod == null || classNameMethod.isEmpty()) {
                Object storedId = props.get("id");
                if (storedId != null) {
                    classNameMethod = MethodNeo4jIds.logicalIdFromStorageId(String.valueOf(storedId));
                }
            }
            if (classNameMethod == null || classNameMethod.isEmpty()) {
                chainIncomplete = true;
                continue;
            }
            stainClassTrack.add(classNameMethod);
        }
        if (stainClassTrack.isEmpty()) {
            log.warn("relationship 未包含可解析的方法节点，跳过本条结果，ruleId={}", ruleId);
            return null;
        }
        if (syntheticStripped > 0) {
            log.info("event=taint.synthetic-entry-stripped ruleId={} stripped={} root={}",
                    ruleId, syntheticStripped, stainClassTrack.get(0));
        }
        String firstVar = rootVar != null ? rootVar : "x";
        Map<String, Object> rootNodeMap = result.get(firstVar) instanceof Map
                ? (Map<String, Object>) result.get(firstVar) : null;
        Map<String, Object> properties = rootNodeMap != null && rootNodeMap.get("properties") instanceof Map
                ? (Map<String, Object>) rootNodeMap.get("properties") : null;
        if (properties == null) {
            // M3 修复：根节点属性缺失时无法构造稳定 vulnKey，记录只会造成键碰撞，直接跳过
            log.warn("关系路径根节点 '{}' 缺少 properties，无法构造 vulnKey，跳过本条结果，ruleId={}",
                    firstVar, ruleId);
            return null;
        }
        String className = propertyText(properties, "className");
        String methodName = propertyText(properties, "name");
        String line = propertyText(properties, "line");
        // M3 修复：与落库查找侧（DefaultEngineFindingFactory）共用同一个键构造函数
        String vulnKey = TaintFindingKeys.vulnKey(className, methodName, line);
        String sinkPattern = result.get("sinkPattern") != null
                ? String.valueOf(result.get("sinkPattern")) : "";
        String sanitizerPattern = result.get("sanitizerPattern") != null
                ? String.valueOf(result.get("sanitizerPattern")) : "";
        TaintSinkSpec sinkSpec = new TaintSinkSpec(ruleId, sinkPattern, sanitizerPattern,
                stainClassTrack.get(stainClassTrack.size() - 1));
        return new ChainWork(projectId, ruleId, stainClassTrack, vulnKey, sinkSpec, result, chainIncomplete);
    }

    /**
     * T1/TODO-148：逐跳结果 memo（内容寻址，进程内跨扫描共享——键含 projectId 与本跳源码
     * 内容指纹，代码变更后 key 必变不会命中旧 CPG；上限 {@link #HOP_MEMO_CAP} 条防膨胀，
     * 超限直算不缓存）。
     */
    private static final int HOP_MEMO_CAP = 32768;
    private final java.util.concurrent.ConcurrentHashMap<String, CPGGraph> hopResultMemo =
            new java.util.concurrent.ConcurrentHashMap<String, CPGGraph>();
    private final java.util.concurrent.atomic.AtomicLong hopMemoHits =
            new java.util.concurrent.atomic.AtomicLong();
    private final java.util.concurrent.atomic.AtomicLong hopMemoMisses =
            new java.util.concurrent.atomic.AtomicLong();

    private CPGGraph memoizedHopResult(CodeParser.ParseResult parseResult,
                                       String fullCode,
                                       int projectId,
                                       String sign,
                                       String nextEntryName,
                                       Set<Integer> incomingIndices,
                                       TaintHopOptions hopOptions,
                                       String hopMode,
                                       CrossHopTaintState crossHopState) {
        String memoKey = hopMemoKey(projectId, hopMode, sign, nextEntryName,
                hopOptions.getSanitizerPattern(), incomingIndices, crossHopState, fullCode);
        if (hopResultMemo.size() < HOP_MEMO_CAP) {
            CPGGraph cached = hopResultMemo.get(memoKey);
            if (cached != null) {
                hopMemoHits.incrementAndGet();
                return cached;
            }
        }
        hopMemoMisses.incrementAndGet();
        CPGGraph computed = cpgFlowService.buildAndSaveFlowGraphFull(
                parseResult, Long.valueOf(projectId), fullCode, sign, nextEntryName,
                incomingIndices, hopOptions);
        if (hopResultMemo.size() < HOP_MEMO_CAP) {
            hopResultMemo.putIfAbsent(memoKey, computed);
        }
        return computed;
    }

    /**
     * memo 键构造（包级可见供回归测试锁定语义）。
     * 必须含本跳源码内容指纹：sign 只是方法名（entryName），改码重扫时方法名不变，
     * 不含内容指纹会命中改码前的旧 CPG——用旧代码的图做污点分析，产生跨扫描污染
     *（2026-10 修复：原 key 缺内容维度，注释声称"内容寻址"但实际只有方法名）。
     */
    static String hopMemoKey(int projectId,
                             String hopMode,
                             String sign,
                             String nextEntryName,
                             String sanitizerPattern,
                             Set<Integer> incomingIndices,
                             CrossHopTaintState crossHopState,
                             String fullCode) {
        return projectId + "|" + hopMode + "|" + safeKeyPart(sign) + "|"
                + safeKeyPart(nextEntryName) + "|" + safeKeyPart(sanitizerPattern)
                + "|" + indicesKey(incomingIndices) + "|" + crossHopKey(crossHopState)
                + "|" + contentFingerprint(fullCode);
    }

    /** 本跳源码内容指纹（sha256 前 16 位 hex）：memo 键的内容维度。 */
    private static String contentFingerprint(String fullCode) {
        if (fullCode == null || fullCode.isEmpty()) {
            return "empty";
        }
        try {
            java.security.MessageDigest digest =
                    java.security.MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(fullCode.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(16);
            for (int i = 0; i < 8; i++) {
                hex.append(String.format("%02x", hash[i]));
            }
            return hex.toString();
        } catch (java.security.NoSuchAlgorithmException e) {
            // JVM 必带 SHA-256；极端情况下退化为长度指纹（仍可区分多数改码场景）
            return "len:" + fullCode.length();
        }
    }

    private static String safeKeyPart(String value) {
        return value == null ? "" : value;
    }

    private static String indicesKey(Set<Integer> indices) {
        if (indices == null || indices.isEmpty()) {
            return "-";
        }
        List<Integer> sorted = new ArrayList<Integer>(indices);
        java.util.Collections.sort(sorted);
        return sorted.toString();
    }

    private static String crossHopKey(CrossHopTaintState state) {
        if (state == null) {
            return "-";
        }
        // TODO-209/J1：容器键位投影必须进 memo 键——不同投影（污键集不同）若同键会命中同一
        // 缓存产生不可复现判定（设计稿 §5 风险项：memo 键遗漏是最隐蔽的坑）
        Map<Integer, Map<String, Boolean>> projections = state.getContainerKeyProjections();
        String projectionKey;
        if (projections == null || projections.isEmpty()) {
            projectionKey = "-";
        } else {
            java.util.TreeMap<Integer, java.util.TreeMap<String, Boolean>> sorted =
                    new java.util.TreeMap<Integer, java.util.TreeMap<String, Boolean>>();
            for (Map.Entry<Integer, Map<String, Boolean>> e : projections.entrySet()) {
                sorted.put(e.getKey(), new java.util.TreeMap<String, Boolean>(e.getValue()));
            }
            projectionKey = sorted.toString();
        }
        // TODO-210/J2：字段槽投影进 memo 键（J1 防串台同款——不同投影不得同键）
        Map<String, Boolean> fieldProjection = state.getFieldTaintProjection();
        String fieldKey = fieldProjection == null || fieldProjection.isEmpty()
                ? "-" : new java.util.TreeMap<String, Boolean>(fieldProjection).toString();
        return indicesKey(state.getTaintedParamIndices()) + "/"
                + (state.getTaintedArgVarNames() == null ? "-" : new java.util.TreeMap<Integer, String>(state.getTaintedArgVarNames()).toString())
                + "/"
                + (state.getTaintedArgVarTypes() == null ? "-" : new java.util.TreeMap<Integer, String>(state.getTaintedArgVarTypes()).toString())
                + "/"
                + projectionKey
                + "/"
                + fieldKey;
    }

    private void trackSingleResult(ChainWork work,
                                   TaintArtifactSession artifactSession,
                                   Map<String, Boolean> legacyVerdicts,
                                   Map<String, FindingVerdict> verdicts,
                                   Map<String, String> reasons,
                                   Map<String, TaintConfidencePolicy.ChainTraceSummary> traceSummaries,
                                   AtomicBoolean timeoutFlag)
            throws IOException {
        CrossHopTaintState crossHopState = null;
        boolean nextHopV1Fallback = false;
        boolean assumedSource = false;
        boolean incompleteBinding = false;
        // 模块层收尾：verdict 落账与链轨迹记账收口到 EvidenceAggregator（verdict 降级为证据投影）
        EvidenceAggregator aggregator = new EvidenceAggregator(
                legacyVerdicts, verdicts, reasons, traceSummaries);

        Iterator<String> iterator = work.stainClassTrack.iterator();
        if (!iterator.hasNext()) {
            return;
        }
        String entryName = iterator.next();
        ChainTrace trace = new ChainTrace(work.ruleId, work.vulnKey,
                work.stainClassTrack.size() - 1);
        trace.setChainNodes(work.stainClassTrack);
        boolean firstHop = true;
        try {
            if (work.chainIncomplete) {
                // M4 修复：链路存在缺失节点 —— 静默压缩会导致跨跳参数绑定错位，显式降级并透出原因
                // 2026-09-05 整改：记录 CHAIN_INCOMPLETE 断因（引擎局限），入口未分类标 UNKNOWN——
                // 未执行任何跳分析的链不再按 legacy 两档冒充 Web 入口拿 50 基础分
                trace.recordBindingCause(TaintBindingCause.CHAIN_INCOMPLETE.name());
                markUnclassifiedEntryUnknown(trace);
                aggregator.settle(work.ruleId, work.vulnKey, trace,
                        FindingVerdict.INCONCLUSIVE, "调用链存在缺失节点，链路不完整，未执行逐跳追踪");
                return;
            }
            if (work.stainClassTrack.size() == 1) {
                TaintArtifactSession.ClassSource classSource = artifactSession.loadForMethodEntry(entryName);
                if (classSource == null) {
                    aggregator.settle(work.ruleId, work.vulnKey, trace, FindingVerdict.INCONCLUSIVE,
                            "缺少单方法 Sink 所需的类源码或字节码: " + entryName);
                    return;
                }
                SingleMethodTaintAnalyzer.Result local = SingleMethodTaintAnalyzer.analyze(
                        classSource.parseResult, classSource.fullCode, entryName,
                        work.sinkSpec.forCandidate(entryName),
                        cpgFlowService.sourceEntriesWithMarkers());
                // H3 修复：超时后主线程可能正在序列化 resultRow（普通 HashMap），残余任务不得再写
                if (timeoutFlag == null || !timeoutFlag.get()) {
                    work.resultRow.put("localTaintVerdict", local.getVerdict().name());
                    work.resultRow.put("localTaintReason", local.getReason());
                    if (local.getSinkLine() != null) {
                        work.resultRow.put("localSinkLine", local.getSinkLine());
                    }
                }
                aggregator.settle(work.ruleId, work.vulnKey, trace,
                        local.getVerdict(), local.getVerdict() == FindingVerdict.PROVEN ? null : local.getReason());
                // 单方法链：PROVEN 视为贯通命中；
                // M5 修复：入口性质取自分析器透出的 assumedSource（全参数回退入口），
                // 不再恒为 false —— Result 只会产出 PROVEN/SANITIZED/NOT_REACHABLE/INCONCLUSIVE
                trace.setEntryAssumed(local.isAssumedSource());
                // 2026-09-05 整改：单方法链与多跳链首同口径记录入口 taxonomy 分类
                if (local.getSourceKind() != null) {
                    trace.setSourceKind(local.getSourceKind());
                }
                // TODO-138：单方法链同口径透出 Web 源细档类别
                if (local.getSourceCategories() != null && !local.getSourceCategories().isEmpty()) {
                    trace.setSourceCategories(
                            new java.util.ArrayList<String>(local.getSourceCategories()));
                }
                // 源 API 证据（sourceRequired 闸门用）：单方法链即唯一一跳的证据
                trace.addSourceApiEvidence(local.getSourceApiEvidence());
                trace.setSinkConfirmed(local.getVerdict() == FindingVerdict.PROVEN);
                trace.setFullyPropagated(local.getVerdict() == FindingVerdict.PROVEN
                        || local.getVerdict() == FindingVerdict.CANDIDATE);
                return;
            }
            int hopIndex = 0;
            while (iterator.hasNext()) {
                String sign = entryName;
                int lastDotIdx = sign.lastIndexOf('.');
                if (lastDotIdx <= 0) {
                    log.error("调用链节点标识格式异常，entryName={}，中断链", sign);
                    trace.recordBindingCause(TaintBindingCause.NODE_ID_INVALID.name());
                    markUnclassifiedEntryUnknown(trace);
                    aggregator.settle(work.ruleId, work.vulnKey, trace,
                            FindingVerdict.INCONCLUSIVE, "调用链节点标识格式异常: " + sign);
                    trace.markBroken(hopIndex);
                    return;
                }
                TaintArtifactSession.ClassSource classSource = artifactSession.loadForMethodEntry(sign);
                if (classSource == null) {
                    log.error("找不到类文件 {}，中断链", sign);
                    // 2026-09-05 整改：缺类源码是制品/引擎局限（证据缺失≠真实不可达），记录断因
                    trace.recordBindingCause(TaintBindingCause.MISSING_CLASS_SOURCE.name());
                    markUnclassifiedEntryUnknown(trace);
                    aggregator.settle(work.ruleId, work.vulnKey, trace,
                            FindingVerdict.INCONCLUSIVE, "缺少污点追踪所需的类源码或字节码: " + sign);
                    trace.markBroken(hopIndex);
                    return;
                }

                String nextEntryName = iterator.next();
                TaintHopOptions hopOptions;
                Set<Integer> incomingIndices;
                String sanitizerPattern = work.sinkSpec.getSanitizerPattern();
                String hopMode;
                if (nextHopV1Fallback) {
                    // B4：mid-chain 全参回退跳改用 v1Fallback（保留 sanitizer 判定，
                    // 原 hopOptions=null 会让回退跳完全跳过净化拦截）
                    hopOptions = TaintHopOptions.v1Fallback(sanitizerPattern);
                    incomingIndices = null;
                    hopMode = "fallback";
                    nextHopV1Fallback = false;
                } else if (crossHopState == null) {
                    hopOptions = TaintHopOptions.v2ChainEntry(sanitizerPattern);
                    incomingIndices = null;
                    hopMode = "entry";
                } else {
                    hopOptions = TaintHopOptions.v2(crossHopState, sanitizerPattern);
                    incomingIndices = crossHopState.getTaintedParamIndices();
                    hopMode = "v2";
                }

                CodeParser.ParseResult parseResult = classSource.parseResult;
                String fullCode = classSource.fullCode;

                // T1/TODO-148：逐跳结果内容寻址 memo——公共 Sink 场景上千条链共享同一批
                // 后缀跳，(projectId, 本跳, 下一跳, 传入污点状态) 相同则直接复用已算的
                // CPGGraph（只读共享：消费侧拷贝 indices/varNames/varTypes）。复杂度由
                // O(链数×跳数) 塌缩到 O(不同后缀跳数)；键含 projectId，跨扫描并发安全。
                CPGGraph hopResult = memoizedHopResult(parseResult, fullCode, work.projectId,
                        sign, nextEntryName, incomingIndices, hopOptions, hopMode, crossHopState);

                boolean isContinue = Boolean.TRUE.equals(hopResult.getIsContinue());
                // 源 API 证据（sourceRequired 闸门用）：逐跳累计成全链并集——断跳的证据也计入
                // （链在下游断掉不代表本跳没识别到规则源）
                if (hopResult.getSourceApiEvidence() != null) {
                    trace.addSourceApiEvidence(hopResult.getSourceApiEvidence());
                }
                if (firstHop) {
                    // 入口可信度与 verdict 降级都只看链首是否真 Web 源，
                    // 避免被中间跳 V1_ALL_PARAMS 回退污染（M8 修复：assumedSource 不再累计所有跳）
                    trace.setEntryAssumed(hopResult.isAssumedTaintSource());
                    // 入口层：链首 taxonomy 分类（多档基础分）
                    trace.setSourceKind(hopResult.getSourceKind());
                    // TODO-138：链首 Web 源细档类别（仅链首跳有值）
                    if (hopResult.getSourceCategories() != null && !hopResult.getSourceCategories().isEmpty()) {
                        trace.setSourceCategories(
                                new java.util.ArrayList<String>(hopResult.getSourceCategories()));
                    }
                    assumedSource = hopResult.isAssumedTaintSource();
                    firstHop = false;
                }
                incompleteBinding |= hopResult.isIncompleteTaintBinding();
                // Phase A：逐跳绑定失败原因入轨迹（供断因分布统计与诊断）
                if (hopResult.getBindingFailCause() != null) {
                    trace.recordBindingCause(hopResult.getBindingFailCause().name());
                }
                if (isContinue) {
                    trace.markHopPropagated();
                    crossHopState = CrossHopTaintState.fromHopResult(
                            new LinkedHashSet<Integer>(hopResult.getTaintedArgIndices()),
                            hopResult.getTaintedArgVarNames(),
                            hopResult.getTaintedArgVarTypes(),
                            hopResult.getTaintedArgContainerProjections(),
                            hopResult.getTaintedFieldProjection());
                    if (crossHopState.isEmpty()) {
                        crossHopState = null;
                        nextHopV1Fallback = true;
                    }
                    entryName = nextEntryName;
                    if (!iterator.hasNext()) {
                        // 模块层拆分试点：末跳判定收口到 SinkMatcher（M2 危险参数位口径也在此统一）
                        SinkMatcher.Outcome outcome = SinkMatcher.evaluateLastHop(
                                nextEntryName, hopResult.getTaintedArgIndices(), work.sinkSpec,
                                assumedSource, incompleteBinding);
                        aggregator.settle(work.ruleId, work.vulnKey, trace, outcome);
                        trace.setFullyPropagated(true);
                        trace.setSinkConfirmed(outcome.isHit());
                    }
                } else {
                    // 模块层拆分试点：断跳判定收口到 SinkMatcher（含 SANITIZED 区分）
                    // 模式型短路：断跳目标即最终 Sink 时传入其签名，供零参数 Sink 判定
                    // 2026-09-05 整改：透传断因——引擎局限断链判 INCONCLUSIVE（证据缺失≠不可达），
                    // 否定性封顶只作用于真否定
                    SinkMatcher.Outcome outcome = SinkMatcher.evaluateBrokenHop(
                            assumedSource, incompleteBinding, hopResult.isSanitizerIntercepted(),
                            !iterator.hasNext() ? nextEntryName : null,
                            hopResult.getBindingFailCause(),
                            !iterator.hasNext() ? work.sinkSpec : null);
                    aggregator.settle(work.ruleId, work.vulnKey, trace, outcome);
                    trace.markBroken(hopIndex);
                    return;
                }
                hopIndex++;
            }
        } catch (Exception chainFailure) {
            // H2 修复：链级异常隔离 —— 单条链失败（类文件损坏/反编译异常/解析边界等）
            // 只把该链降级为 INCONCLUSIVE，不再上抛导致 invokeAll 的 firstFailure
            // 让已完成的 N-1 条链结果被整阶段丢弃
            log.warn("污点链分析异常，按 INCONCLUSIVE 降级，ruleId={} vulnKey={}: {}",
                    work.ruleId, work.vulnKey, chainFailure.getMessage(), chainFailure);
            trace.recordBindingCause(TaintBindingCause.ANALYSIS_ERROR.name());
            markUnclassifiedEntryUnknown(trace);
            aggregator.settle(work.ruleId, work.vulnKey, trace,
                    FindingVerdict.INCONCLUSIVE, "链级污点分析异常: " + safeMessage(chainFailure));
        } finally {
            aggregator.recordTrace(trace);
        }
    }

    /**
     * 引擎局限导致的未执行/未分类入口标 UNKNOWN：链没跑起来（链路不完整/节点格式异常/
     * 缺类源码）时无从判断入口是否外部输入，不得按 legacy 两档冒充 Web 入口拿 50 基础分
     * （修复"未分析的链比分析过的链分数还高"的倒挂）。
     */
    private static void markUnclassifiedEntryUnknown(ChainTrace trace) {
        if (trace.getSourceKind() == null || trace.getSourceKind().isEmpty()) {
            trace.setSourceKind(SourceClassifier.SourceKind.UNKNOWN.name());
        }
    }

    private static String safeMessage(Throwable error) {
        return error != null && error.getMessage() != null && !error.getMessage().trim().isEmpty()
                ? error.getMessage() : error.getClass().getSimpleName();
    }

    private static String propertyText(Map<String, Object> properties, String key) {
        Object value = properties != null ? properties.get(key) : null;
        return value != null ? String.valueOf(value) : "";
    }

    /** 行结构里节点 Map 的 {@code properties}；节点不是 Map 或缺 properties 时返回 null。 */
    @SuppressWarnings("unchecked")
    private static Map<String, Object> nodeProperties(Object nodeObject) {
        if (!(nodeObject instanceof Map)) {
            return null;
        }
        Object propertiesObject = ((Map<?, ?>) nodeObject).get("properties");
        return propertiesObject instanceof Map ? (Map<String, Object>) propertiesObject : null;
    }

    private static final class ChainWork {
        private final int projectId;
        private final Long ruleId;
        private final List<String> stainClassTrack;
        private final String vulnKey;
        private final TaintSinkSpec sinkSpec;
        private final Map<String, Object> resultRow;
        /** M4：关系路径中存在无法解析的节点（链路被截断/压缩的风险），追踪时降级为 INCONCLUSIVE。 */
        private final boolean chainIncomplete;

        private ChainWork(int projectId, Long ruleId, List<String> stainClassTrack, String vulnKey,
                          TaintSinkSpec sinkSpec, Map<String, Object> resultRow, boolean chainIncomplete) {
            this.projectId = projectId;
            this.ruleId = ruleId;
            this.stainClassTrack = stainClassTrack;
            this.vulnKey = vulnKey;
            this.sinkSpec = sinkSpec;
            this.resultRow = resultRow;
            this.chainIncomplete = chainIncomplete;
        }
    }
}
