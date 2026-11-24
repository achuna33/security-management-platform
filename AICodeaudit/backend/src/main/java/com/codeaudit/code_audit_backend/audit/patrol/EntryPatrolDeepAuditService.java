package com.codeaudit.code_audit_backend.audit.patrol;

import com.alibaba.fastjson2.JSON;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogRecord;
import com.codeaudit.code_audit_backend.audit.ai.DeepAuditAnswerParser;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentGraphRunner;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.tools.ArchiveSearchTools;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentToolbox;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.PiScenePolicy;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.SkillEngineStreamingTurnRunner;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentOutcome;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.analysis.FindingEvidencePersistenceService;
import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.model.EntryPatrolResult;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.EntryPatrolResultRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.utils.LogUtils;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.annotation.PreDestroy;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 两段式深审服务（鉴权 fail-open 专项）——巡检轨道第二段：对第一段
 * {@link EntryPatrolOrchestrator} 产出的 confirmed/review 权限类结果行做根因级
 * 定向复核（窄上下文 + 输入组合矩阵方法论，见 {@link EntryPatrolDeepAuditPrompts}），
 * 把「组件级怀疑」升级为「可触发的绕过」（trigger_params + bypass_path + poc_request）。
 *
 * <p>与第一段的能力分工（jimureport-1.7.8 基准实测结论）：第一段大范围单次审计
 * 能定位组件与通道但常止步于定性（引用了查库分支却未推出「查无记录落空放行」）；
 * 第二段改任务形状（单一问题+预装链上下文+更多轮次）逼出逻辑反转。</p>
 *
 * <p>回写：深审结论落 {@link EntryPatrolResult} 的 deep_* 列；BYPASS_CONFIRMED 时
 * confirmed 行回写既有 Vulnerability 的 AI 结论，review 行（原本不落漏洞表）新建
 * Vulnerability。守门比第一段更严：无触发参数/无路径代码/无 PoC 一律降 NEEDS_REVIEW。</p>
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class EntryPatrolDeepAuditService {

    private final ProjectConfigService projectConfigService;
    private final FindingEvidencePersistenceService findingPersistenceService;
    private final SkillEngineInvoker skillEngineInvoker;
    private final EntryPatrolResultRepository patrolResultRepository;
    private final VulnerabilityRepository vulnerabilityRepository;
    private final AiAuditLogService aiAuditLogService;

    @Value("${uploadFilePath}")
    private String uploadFilePath;

    @Value("${ai.audit.entry-patrol.deep-audit-enabled:false}")
    private boolean enabled;

    @Value("${ai.audit.entry-patrol.deep-audit-categories:AUTH_BYPASS,JWT_AUTH_BYPASS,IDOR}")
    private String categoriesConfig;

    @Value("${ai.audit.entry-patrol.deep-audit-verdicts:confirmed,review}")
    private String verdictsConfig;

    @Value("${ai.audit.entry-patrol.deep-audit-max-turns:12}")
    private int deepMaxTurns;

    @Value("${ai.audit.entry-patrol.deep-audit-concurrency:2}")
    private int deepConcurrency;

    @Value("${ai.audit.entry-patrol.deep-audit-max-total-tokens:1000000}")
    private long deepMaxTotalTokens;

    /** 单行深审有界等待（gold-diff dev1 生产实战 2026-11-12：无超时 get() 在 LLM 挂起时把
     * 巡检执行器唯一线程永久焊死——批次队列自此停摆只能重启解锁；超时即取消该行）。 */
    @Value("${ai.audit.entry-patrol.deep-audit-row-timeout-seconds:900}")
    private long deepRowTimeoutSeconds;

    /**
     * TODO-212/PR-B（TODO-214）：模式库项目级增量——与巡检同款绑定（技能目录 patterns/
     * security-config.txt + 总开关），深审的 search_security_config 与一段巡检同一模式库。
     */
    @Value("${ai.audit.entry-patrol.skill-id:}")
    private String skillId;

    @Value("${ai.audit.security-config-patterns.project-overrides-enabled:false}")
    private boolean patternOverridesEnabled;

    /**
     * TODO-212/PR-F（TODO-218）：深审迭代轮上限（Ralph 形态——每轮全新上下文 + 结构化
     * handoff 续审，长链不强行单轮终局）。默认 3；设 1 即旧单轮行为。深审总开关
     * deep-audit-enabled 默认 false——本默认值变更不影响基线行为。
     */
    @Value("${ai.audit.entry-patrol.deep-audit-max-rounds:3}")
    private int deepMaxRounds;

    /** TODO-227 / W2：深审提示词同样附制品配置清单段（与一审共用开关）。默认 false=不变。 */
    @Value("${ai.audit.entry-patrol.config-discovery-enabled:false}")
    private boolean configDiscoveryEnabled;

    /** TODO-228 / W4-1：深审同样接入末轮收割与答案格式校验器（与一审共用开关）。默认 false=现状。 */
    @Value("${ai.audit.entry-patrol.harvest-enabled:false}")
    private boolean harvestEnabled;

    private static final int MAX_ENTRY_SOURCE_CHARS = 24 * 1024;
    private static final int MAX_CHAIN_FILE_CHARS = 8 * 1024;
    private static final int MAX_CHAIN_FILES = 6;

    /** code_ref/ref 中的 .java 文件路径（含嵌套 jar 前缀/包路径），用于预装鉴权链文件。 */
    private static final Pattern JAVA_FILE_IN_REF = Pattern.compile("([\\w$./-]+\\.java)");

    /** 深审 verdict（deep_verdict 列）：FAILED 记录执行失败，防 NULL 过滤下无限重触发。 */
    static final String DEEP_FAILED = "FAILED";

    /** 同项目深审串行（防巡逻批次钩子与手动端点并发重入）。 */
    private final Set<Long> runningProjects = ConcurrentHashMap.newKeySet();

    private final ExecutorService deepExecutor = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "entry-patrol-deep-audit");
        t.setDaemon(true);
        return t;
    });

    @PreDestroy
    public void shutdown() {
        deepExecutor.shutdownNow();
    }

    public boolean isEnabled() {
        return enabled;
    }

    /** 监控可见性：当前深审进行中的项目数（全局，运维监控巡检队列活性用）。 */
    public int activeDeepAuditProjects() {
        return runningProjects.size();
    }

    public List<String> configuredCategories() {
        return splitConfig(categoriesConfig);
    }

    public List<String> configuredVerdicts() {
        return splitConfig(verdictsConfig);
    }

    /** 手动触发：异步执行，立即返回受理候选数（0=无候选或已在跑）。 */
    public Map<String, Object> triggerAsync(Long projectId) {
        if (!enabled) {
            return summaryOf(0, "深审开关未开启（ai.audit.entry-patrol.deep-audit-enabled）");
        }
        int pending = patrolResultRepository
                .findDeepAuditCandidates(projectId, configuredVerdicts(), configuredCategories()).size();
        if (pending == 0) {
            return summaryOf(0, "无待深审候选（权限类 confirmed/review 且未深审的最新行）");
        }
        if (!runningProjects.add(projectId)) {
            return summaryOf(0, "该项目深审已在进行中");
        }
        deepExecutor.submit(() -> {
            try {
                runForProject(projectId);
            } finally {
                runningProjects.remove(projectId);
            }
        });
        return summaryOf(pending, "已受理");
    }

    // 说明：批次结束钩子原走本类的同步 runQuietly——深审单项目可达数小时，同步执行会把
    // EntryPatrolJobService 唯一巡检线程焊死、后续批次整体停摆（2026-11-16 实证）。钩子已改为
    // triggerAsync（deepExecutor 专用线程异步），runQuietly 已删除——勿再为批处理钩子引入同步入口。

    /** 深审执行主流程：候选装配 → 有界并发逐行深审 → 回写。返回汇总。 */
    public Map<String, Object> runForProject(Long projectId) {
        ProjectConfigDTO config = projectConfigService.getProjectConfigByProjectId(projectId);
        if (config == null || config.getFileUuid() == null || config.getFileUuid().trim().isEmpty()) {
            log.warn("[EntryPatrolDeep] 项目未配置制品，跳过深审 projectId={}", projectId);
            return summaryOf(0, "项目未配置制品");
        }
        List<EntryPatrolResult> candidates = patrolResultRepository
                .findDeepAuditCandidates(projectId, configuredVerdicts(), configuredCategories());
        if (candidates.isEmpty()) {
            return summaryOf(0, "无候选");
        }
        long startedAt = System.currentTimeMillis();
        log.info("[EntryPatrolDeep] 开始深审 projectId={} candidates={}", projectId, candidates.size());
        AtomicLong tokensUsed = new AtomicLong(0);
        List<Future<?>> futures = new ArrayList<Future<?>>();
        ExecutorService executor = Executors.newFixedThreadPool(Math.max(1,
                Math.min(deepConcurrency, candidates.size())));
        try {
            for (EntryPatrolResult row : candidates) {
                if (tokensUsed.get() >= deepMaxTotalTokens) {
                    log.warn("[EntryPatrolDeep] token 预算熔断，剩余候选跳过 projectId={} row={}",
                            projectId, row.getLogicalId());
                    break;
                }
                futures.add(executor.submit(() -> {
                    long tokens = auditOneSafe(config, projectId, row);
                    tokensUsed.addAndGet(tokens);
                }));
            }
            for (Future<?> f : futures) {
                try {
                    f.get(deepRowTimeoutSeconds, java.util.concurrent.TimeUnit.SECONDS);
                } catch (java.util.concurrent.TimeoutException te) {
                    f.cancel(true);
                    log.warn("[EntryPatrolDeep] 单行深审超时({}s)取消 projectId={}（执行器线程不得被挂起任务无限占用）",
                            deepRowTimeoutSeconds, projectId);
                } catch (Exception ignored) {
                    // 单行失败已在 auditOneSafe 内落 FAILED
                }
            }
        } finally {
            executor.shutdown();
        }
        Map<String, Object> summary = statsOf(projectId);
        summary.put("candidates", candidates.size());
        summary.put("tokens", tokensUsed.get());
        summary.put("durationMs", System.currentTimeMillis() - startedAt);
        recordLog(projectId, "DEEP_AUDIT_DONE", summary);
        log.info("[EntryPatrolDeep] 深审完成 projectId={} summary={}", projectId, summary);
        return summary;
    }

    private long auditOneSafe(ProjectConfigDTO config, Long projectId, EntryPatrolResult row) {
        try {
            return auditOne(config, projectId, row);
        } catch (Exception e) {
            log.warn("[EntryPatrolDeep] 单行深审异常 projectId={} entry={} reason={}",
                    projectId, row.getLogicalId(), e.getMessage());
            persistDeepVerdict(row, DEEP_FAILED, failJson("DEEP_AUDIT_EXCEPTION: " + e.getMessage()), null);
            return 0;
        }
    }

    /** 单行深审：预装链上下文 → Agent 循环 → 解析 → 守门 → 回写。返回 token 消耗。 */
    long auditOne(ProjectConfigDTO config, Long projectId, EntryPatrolResult row) {
        long startedAt = System.currentTimeMillis();
        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                uploadFilePath, config.getFileUuid(), new DefaultCodeParser())) {
            String entrySource = readEntry(session, row.getFilePath());
            if (entrySource == null) {
                persistDeepVerdict(row, DEEP_FAILED, failJson("入口源码不可得: " + row.getFilePath()), null);
                return 0;
            }
            String chainText = preloadChainFiles(session, row);
            com.codeaudit.code_audit_backend.audit.ai.agentloop.tools.SecurityConfigPatternLibrary patternLibrary =
                    com.codeaudit.code_audit_backend.audit.ai.agentloop.tools.SecurityConfigPatternResolver
                            .resolveForSkill(skillId, patternOverridesEnabled);
            AgentToolbox toolbox = new AgentToolbox()
                    .register(ArchiveSearchTools.searchSecurityConfig(session, patternLibrary))
                    .register(ArchiveSearchTools.grepSource(session))
                    .register(ArchiveSearchTools.discoverSource(session))
                    .register(ArchiveSearchTools.readSourceFile(session));
            AgentGraphRunner runner = new AgentGraphRunner(
                    new SkillEngineStreamingTurnRunner(skillEngineInvoker), toolbox);
            runner.setMaxToolOutputChars(PiScenePolicy.INSPECTION_TOOL_OUTPUT_MAX_CHARS);
            if (harvestEnabled) {
                runner.setFinalTurnHarvest(true);
                runner.setAnswerValidator(answer -> answer != null && !answer.trim().isEmpty()
                        && !DeepAuditAnswerParser.parse(answer).isParseFailed());
            }
            // TODO-212/PR-F（TODO-218）：迭代深审——handoff 未 complete 且未达轮上限时续轮
            // （每轮全新上下文，只传任务重述 + 上一轮 handoff；轮内传输失败仍按旧 3 次重试）。
            int maxRounds = Math.max(1, deepMaxRounds);
            NativeAgentOutcome outcome = null;
            String lastError = null;
            String handoffJson = null;
            DeepAuditHandoffParser.DeepAuditHandoff lastHandoff = null;
            long tokensAcc = 0;
            for (int round = 1; round <= maxRounds; round++) {
                String userPrompt = round == 1
                        ? EntryPatrolDeepAuditPrompts.buildDeepUserPrompt(row, entrySource, chainText)
                        : EntryPatrolDeepAuditPrompts.buildDeepContinuationPrompt(row, handoffJson);
                if (round == 1 && configDiscoveryEnabled) {
                    userPrompt = com.codeaudit.code_audit_backend.audit.ai.ArtifactConfigSections
                            .append(userPrompt, session);
                }
                outcome = null;
                for (int attempt = 0; attempt < 3 && outcome == null; attempt++) {
                    try {
                        NativeAgentOutcome candidateOutcome = runner.run(
                                EntryPatrolDeepAuditPrompts.SYSTEM_PROMPT,
                                userPrompt,
                                PiScenePolicy.forInspection(deepMaxTurns), null, null, null);
                        if (candidateOutcome != null && candidateOutcome.hasAnswer()) {
                            outcome = candidateOutcome;
                        } else {
                            // 传输级失败常以「有 outcome 无答案」返回（Connection refused 等）——按可重试处理
                            lastError = candidateOutcome != null ? candidateOutcome.getError() : "无返回";
                            log.warn("[EntryPatrolDeep] LLM 无答案（第 {} 次）entry={} reason={}",
                                    attempt + 1, row.getLogicalId(), lastError);
                        }
                    } catch (Exception llmEx) {
                        lastError = llmEx.getMessage();
                        log.warn("[EntryPatrolDeep] LLM 调用异常（第 {} 次）entry={} reason={}",
                                attempt + 1, row.getLogicalId(), lastError);
                    }
                    if (outcome == null && attempt < 2) {
                        try {
                            Thread.sleep(5000L);
                        } catch (InterruptedException ie) {
                            Thread.currentThread().interrupt();
                            break;
                        }
                    }
                }
                if (outcome == null) {
                    break;
                }
                tokensAcc += Math.max(0, outcome.getTokensIn()) + Math.max(0, outcome.getTokensOut());
                DeepAuditHandoffParser.DeepAuditHandoff handoff =
                        DeepAuditHandoffParser.parse(outcome.getFullAnswer());
                lastHandoff = handoff;
                if (handoff == null || handoff.isComplete() || handoff.isBlocked() || handoff.hasVerdict) {
                    break;
                }
                handoffJson = handoff.rawJson;
                log.info("[EntryPatrolDeep] 续审第 {}/{} 轮 entry={} unfinished={}",
                        round + 1, maxRounds, row.getLogicalId(), handoff.unfinishedLayers.size());
            }
            conclude(projectId, row, outcome, lastError, tokensAcc,
                    System.currentTimeMillis() - startedAt, lastHandoff);
            return tokensAcc;
        }
    }

    /** 解析 → 守门 → 回写（对齐第一段 conclude 的形态，守门更严）。 */
    void conclude(Long projectId, EntryPatrolResult row, NativeAgentOutcome outcome,
                  String lastError, long tokens, long durationMs,
                  DeepAuditHandoffParser.DeepAuditHandoff lastHandoff) {
        if (outcome == null || !outcome.hasAnswer() || outcome.getFullAnswer() == null) {
            persistDeepVerdict(row, DEEP_FAILED,
                    failJson("DEEP_NO_ANSWER: " + (lastError != null ? lastError : "无返回")), null);
            return;
        }
        DeepAuditAnswerParser.Parsed parsed = DeepAuditAnswerParser.parse(outcome.getFullAnswer());
        if (parsed.isParseFailed()) {
            log.warn("[EntryPatrolDeep] 结论解析失败 entry={} answerHead={}", row.getLogicalId(),
                    outcome.getFullAnswer() != null && outcome.getFullAnswer().length() > 600
                            ? outcome.getFullAnswer().substring(0, 600) : outcome.getFullAnswer());
            persistDeepVerdict(row, DEEP_FAILED, failJson("DEEP_CONCLUSION_UNPARSEABLE"), null);
            return;
        }
        String verdict = parsed.getVerdict();
        if (DeepAuditAnswerParser.VERDICT_NEEDS_REVIEW.equals(verdict)) {
            persistDeepVerdict(row, verdict,
                    resultJson(parsed, null, tokens, durationMs, lastHandoff), null);
            return;
        }
        if (DeepAuditAnswerParser.VERDICT_NOT_BYPASSABLE.equals(verdict)) {
            persistDeepVerdict(row, verdict,
                    resultJson(parsed, null, tokens, durationMs, lastHandoff), null);
            recordLog(projectId, "DEEP_NOT_BYPASSABLE", mapOf("entry", row.getLogicalId()));
            return;
        }
        // BYPASS_CONFIRMED → 深审守门：无触发参数 / 无路径代码 / 无 PoC 一律降复核
        String guardReason = deepGuard(parsed);
        if (guardReason != null) {
            log.info("[EntryPatrolDeep] 守门降复核 entry={} reason={}", row.getLogicalId(), guardReason);
            persistDeepVerdict(row, DeepAuditAnswerParser.VERDICT_NEEDS_REVIEW,
                    resultJson(parsed, guardReason, tokens, durationMs, lastHandoff), null);
            return;
        }
        Long vulnId = escalate(projectId, row, parsed);
        persistDeepVerdict(row, DeepAuditAnswerParser.VERDICT_BYPASS_CONFIRMED,
                resultJson(parsed, null, tokens, durationMs, lastHandoff), vulnId);
        recordLog(projectId, "DEEP_BYPASS_CONFIRMED", mapOf(
                "entry", row.getLogicalId(), "vulnerabilityId", vulnId,
                "triggerParams", parsed.getTriggerParams().size()));
    }

    /**
     * 深审守门：确认绕过必须「可照做」——触发参数（或部署条件型 zero_credential）、
     * 路径代码、PoC 三者齐备，且根因论证有实质长度。缺一即 DEEP_EVIDENCE_GAP 降 NEEDS_REVIEW
     * （比第一段 evidenceGuard 更严：第一段防误报洪泛，本段防「定性不给利用路径」）。
     *
     * <p>zero_credential 通道（2026-11-03 复核行归因）：部署条件型漏洞（如校验钩子未注入
     * 恒放行）的触发条件是部署态而非请求参数——裸请求即达，trigger_params 天然为空；
     * 此时 PoC 本身就是完整的可照做证明，不再强制参数非空（防把已闭合论证误降复核）。</p>
     */
    static String deepGuard(DeepAuditAnswerParser.Parsed parsed) {
        if (parsed.getRootCause() == null || parsed.getRootCause().trim().length() < 20) {
            return "root_cause 缺失或过短";
        }
        if (parsed.getTriggerParams().isEmpty() && !parsed.isZeroCredential()) {
            return "BYPASS_CONFIRMED 要求 trigger_params 非空，或 zero_credential=true（部署条件型，裸请求即达）";
        }
        if (parsed.getBypassPath().isEmpty()) {
            return "BYPASS_CONFIRMED 要求 bypass_path 非空（放行路径代码定位）";
        }
        boolean pathHasCodeRef = false;
        for (DeepAuditAnswerParser.BypassStep step : parsed.getBypassPath()) {
            if (step.getCodeRef() != null && !step.getCodeRef().trim().isEmpty()) {
                pathHasCodeRef = true;
                break;
            }
        }
        if (!pathHasCodeRef) {
            return "bypass_path 缺少 code_ref（无法定位放行代码）";
        }
        if (parsed.getPocRequest() == null || parsed.getPocRequest().trim().isEmpty()
                || "null".equalsIgnoreCase(parsed.getPocRequest().trim())) {
            return "BYPASS_CONFIRMED 要求 poc_request 非空（最小触发请求）";
        }
        return null;
    }

    /**
     * BYPASS_CONFIRMED 的台账升级：confirmed 行覆写既有漏洞结论；review 行新建漏洞。
     * TODO-226：结论列一律写规范值「存在漏洞！」，根因/触发/PoC 进 description——
     * 此前拼进结论列的长文本被读侧判为非终局、归并成「需要人工复核」。
     */
    private Long escalate(Long projectId, EntryPatrolResult row, DeepAuditAnswerParser.Parsed parsed) {
        if (row.getVulnerabilityId() != null) {
            PatrolConclusionWriter.markDeepConfirmed(vulnerabilityRepository, row.getVulnerabilityId(),
                    parsed.getRootCause(), triggerBrief(parsed), parsed.getPocRequest());
            // 与新建分支同口径：请求包进统一口径 finding.httpRequests（补挂到一审落库的证据行）。
            // 深审结果本体另存 entry_patrol_results.deep_result_json，读侧亦可查询期派生。
            findingPersistenceService.attachHttpRequestsToVulnerabilityEvidence(row.getProjectId(),
                    row.getVulnerabilityId(), com.codeaudit.code_audit_backend.audit.ai.HttpRequestPacketNormalizer
                            .toPacket(parsed.getPocRequest()));
            return row.getVulnerabilityId();
        }
        // review 行原本不落漏洞表：深审确认后新建（findingKey 带 deep 段防与第一段指纹冲突）
        try {
            UnifiedFinding finding = new UnifiedFinding();
            finding.setFindingKey("ai-patrol-deep|" + row.getLogicalId() + "|"
                    + (row.getCategory() != null ? row.getCategory() : "AUTH_BYPASS"));
            finding.setProjectId(projectId);
            finding.setEngine(AnalysisEngineCodes.AI_PATROL);
            finding.setAlgorithmVersion("entry-patrol-deep/1");
            finding.setRuleCode("entry-patrol-deep-auth-bypass");
            finding.setType(row.getCategory() != null ? row.getCategory() : "AUTH_BYPASS");
            finding.setSeverity("HIGH");
            finding.setTitle("深审确认: 未授权可绕过 @ " + row.getMethodName());
            finding.setDescription(parsed.getRootCause() + "\n" + PatrolConclusionWriter.DEEP_DETAIL_MARKER + " "
                    + triggerBrief(parsed) + "\nPoC: " + parsed.getPocRequest());
            finding.setRecommendation(parsed.getFixSuggestions());
            finding.setFile(row.getFilePath());
            finding.setLine(row.getLineNumber());
            finding.setMethodName(row.getMethodName());
            finding.setProofStatus(FindingVerdict.CANDIDATE);
            finding.setConfidenceScore(0.8d);
            // 请求包进统一口径 finding.httpRequests（随证据包持久化）：读侧只认 finding.httpRequests
            // 与 aiAuditResult.poc_http_request，此前 pocRequest 只进 patrolEvidence，面板取不到。
            finding.setHttpRequests(com.codeaudit.code_audit_backend.audit.ai.HttpRequestPacketNormalizer
                    .toPacket(parsed.getPocRequest()));
            Map<String, Object> ev = new LinkedHashMap<String, Object>();
            ev.put("deepVerdict", DeepAuditAnswerParser.VERDICT_BYPASS_CONFIRMED);
            ev.put("rootCause", parsed.getRootCause());
            ev.put("triggerParams", parsed.getTriggerParams());
            ev.put("bypassPath", parsed.getBypassPath());
            ev.put("pocRequest", parsed.getPocRequest());
            ev.put("sourceVerdict", row.getVerdict());
            finding.setPatrolEvidence(ev);
            Long vulnId = findingPersistenceService.persist("entry-patrol-deep", finding, null, true);
            // 新建行的 description 已含根因/触发参数/PoC，这里只置结论规范值
            PatrolConclusionWriter.markConfirmed(vulnerabilityRepository, vulnId);
            return vulnId;
        } catch (Exception e) {
            log.warn("[EntryPatrolDeep] 深审发现新建漏洞失败 entry={} reason={}",
                    row.getLogicalId(), e.getMessage());
            return null;
        }
    }

    /** 预装鉴权链文件：从上游 defect_components[].code_ref 与 evidence_refs[].ref 提取 .java 路径。 */
    String preloadChainFiles(ProjectArchiveSession session, EntryPatrolResult row) {
        Set<String> refs = new java.util.LinkedHashSet<String>();
        collectJavaRefs(refs, row.getComponentsJson());
        collectJavaRefs(refs, row.getEvidenceRefsJson());
        if (row.getAuthzDetail() != null) {
            collectJavaRefs(refs, row.getAuthzDetail());
        }
        refs.remove(row.getFilePath());
        StringBuilder sb = new StringBuilder();
        int loaded = 0;
        for (String ref : refs) {
            if (loaded >= MAX_CHAIN_FILES) {
                break;
            }
            try {
                String source = session.readEntryText(ref, MAX_CHAIN_FILE_CHARS);
                if (source != null) {
                    sb.append("// ── ").append(ref).append(" ──\n").append(source).append("\n\n");
                    loaded++;
                }
            } catch (Exception e) {
                log.debug("[EntryPatrolDeep] 链文件读取失败（跳过）{}: {}", ref, e.getMessage());
            }
        }
        return sb.length() > 0 ? sb.toString() : null;
    }

    private static void collectJavaRefs(Set<String> out, String jsonOrText) {
        if (jsonOrText == null || jsonOrText.trim().isEmpty()) {
            return;
        }
        Matcher m = JAVA_FILE_IN_REF.matcher(jsonOrText);
        while (m.find() && out.size() < 16) {
            out.add(m.group(1));
        }
    }

    private void persistDeepVerdict(EntryPatrolResult row, String deepVerdict,
                                    String deepResultJson, Long deepVulnerabilityId) {
        try {
            row.setDeepVerdict(deepVerdict);
            row.setDeepResultJson(deepResultJson);
            if (deepVulnerabilityId != null) {
                row.setDeepVulnerabilityId(deepVulnerabilityId);
            }
            row.setDeepAuditedAt(LocalDateTime.now());
            patrolResultRepository.save(row);
        } catch (Exception e) {
            log.warn("[EntryPatrolDeep] 深审结论落库失败 entry={} reason={}",
                    row.getLogicalId(), e.getMessage());
        }
    }

    private String readEntry(ProjectArchiveSession session, String filePath) {
        try {
            return session.readEntryText(filePath, MAX_ENTRY_SOURCE_CHARS);
        } catch (Exception e) {
            log.debug("[EntryPatrolDeep] 入口源码读取失败 {}: {}", filePath, e.getMessage());
            return null;
        }
    }

    private static String resultJson(DeepAuditAnswerParser.Parsed parsed, String guardReason,
                                     long tokens, long durationMs) {
        return resultJson(parsed, guardReason, tokens, durationMs, null);
    }

    /** PR-F 扩展：轮耗尽仍未 complete 时，unfinished_layers 显式进结果（人工复核聚焦材料）。 */
    private static String resultJson(DeepAuditAnswerParser.Parsed parsed, String guardReason,
                                     long tokens, long durationMs,
                                     DeepAuditHandoffParser.DeepAuditHandoff lastHandoff) {
        Map<String, Object> m = new LinkedHashMap<String, Object>();
        m.put("verdict", parsed.getVerdict());
        m.put("rootCause", parsed.getRootCause());
        m.put("triggerParams", parsed.getTriggerParams());
        m.put("zeroCredential", parsed.isZeroCredential());
        m.put("bypassPath", parsed.getBypassPath());
        m.put("pocRequest", parsed.getPocRequest());
        m.put("evidenceRefs", parsed.getEvidenceRefs());
        m.put("fixSuggestions", parsed.getFixSuggestions());
        if (guardReason != null) {
            m.put("guardReason", guardReason);
        }
        if (lastHandoff != null && !lastHandoff.isComplete()
                && !lastHandoff.unfinishedLayers.isEmpty()) {
            m.put("unfinishedLayers", lastHandoff.unfinishedLayers);
            m.put("handoffStatus", lastHandoff.status);
        }
        m.put("tokens", tokens);
        m.put("durationMs", durationMs);
        return JSON.toJSONString(m);
    }

    private static String failJson(String reason) {
        return JSON.toJSONString(Collections.singletonMap("error", reason));
    }

    /** 项目深审覆盖统计（查询端点用）。 */
    public Map<String, Object> statsOf(Long projectId) {
        List<EntryPatrolResult> rows = patrolResultRepository.findDeepAuditedRows(projectId);
        int confirmed = 0;
        int notBypassable = 0;
        int needsReview = 0;
        int failed = 0;
        for (EntryPatrolResult r : rows) {
            String v = r.getDeepVerdict();
            if (DeepAuditAnswerParser.VERDICT_BYPASS_CONFIRMED.equals(v)) {
                confirmed++;
            } else if (DeepAuditAnswerParser.VERDICT_NOT_BYPASSABLE.equals(v)) {
                notBypassable++;
            } else if (DeepAuditAnswerParser.VERDICT_NEEDS_REVIEW.equals(v)) {
                needsReview++;
            } else {
                failed++;
            }
        }
        Map<String, Object> m = new LinkedHashMap<String, Object>();
        m.put("bypassConfirmed", confirmed);
        m.put("notBypassable", notBypassable);
        m.put("needsReview", needsReview);
        m.put("failed", failed);
        return m;
    }

    /** 深审行查询（端点用）：最新批次口径的深审行 + 统计。 */
    public Map<String, Object> deepResults(Long projectId) {
        Map<String, Object> out = new LinkedHashMap<String, Object>();
        out.put("projectId", projectId);
        out.put("stats", statsOf(projectId));
        List<Map<String, Object>> rows = new ArrayList<Map<String, Object>>();
        for (EntryPatrolResult r : patrolResultRepository.findDeepAuditedRows(projectId)) {
            Map<String, Object> m = new LinkedHashMap<String, Object>();
            m.put("id", r.getId());
            m.put("logicalId", r.getLogicalId());
            m.put("filePath", r.getFilePath());
            m.put("className", r.getClassName());
            m.put("methodName", r.getMethodName());
            m.put("route", r.getRoute());
            m.put("category", r.getCategory());
            m.put("verdict", r.getVerdict());
            m.put("deepVerdict", r.getDeepVerdict());
            m.put("deepResult", parseJsonObject(r.getDeepResultJson()));
            m.put("deepVulnerabilityId", r.getDeepVulnerabilityId());
            m.put("deepAuditedAt", r.getDeepAuditedAt());
            rows.add(m);
        }
        out.put("results", rows);
        return out;
    }

    private static Object parseJsonObject(String json) {
        if (json == null || json.trim().isEmpty()) {
            return null;
        }
        try {
            return JSON.parse(json);
        } catch (Exception e) {
            return null;
        }
    }

    private void recordLog(Long projectId, String eventType, Map<String, Object> details) {
        try {
            AiAuditLogRecord record = AiAuditLogRecord.of(eventType, "STATUS_SUCCESS")
                            .operator(LogUtils.resolveUsername())
                            .projectId(projectId)
                            .scene("deep_audit");
            for (Map.Entry<String, Object> e : details.entrySet()) {
                record.detail(e.getKey(), e.getValue());
            }
            aiAuditLogService.record(record);
        } catch (Exception e) {
            log.debug("[EntryPatrolDeep] 审计日志记录失败（不阻断）: {}", e.getMessage());
        }
    }

    private static String triggerBrief(DeepAuditAnswerParser.Parsed parsed) {
        StringBuilder sb = new StringBuilder();
        for (DeepAuditAnswerParser.TriggerParam p : parsed.getTriggerParams()) {
            if (sb.length() > 0) {
                sb.append("; ");
            }
            sb.append(p.getName()).append("(").append(p.getSource()).append(")")
                    .append(p.getConstruction().isEmpty() ? "" : "=" + brief(p.getConstruction(), 80));
        }
        return sb.toString();
    }

    private static String brief(String text, int max) {
        if (text == null) {
            return "";
        }
        String flat = text.replace("\n", " ").replace("\r", "");
        return flat.length() <= max ? flat : flat.substring(0, max) + "…";
    }

    private static Map<String, Object> summaryOf(int candidates, String message) {
        Map<String, Object> m = new LinkedHashMap<String, Object>();
        m.put("accepted", candidates);
        m.put("message", message);
        return m;
    }

    private static Map<String, Object> mapOf(Object... kv) {
        Map<String, Object> m = new LinkedHashMap<String, Object>();
        for (int i = 0; i + 1 < kv.length; i += 2) {
            m.put(String.valueOf(kv[i]), kv[i + 1]);
        }
        return m;
    }

    private static List<String> splitConfig(String raw) {
        List<String> out = new ArrayList<String>();
        if (raw != null) {
            for (String part : raw.split(",")) {
                String v = part.trim();
                if (!v.isEmpty()) {
                    out.add(v);
                }
            }
        }
        return out;
    }
}
