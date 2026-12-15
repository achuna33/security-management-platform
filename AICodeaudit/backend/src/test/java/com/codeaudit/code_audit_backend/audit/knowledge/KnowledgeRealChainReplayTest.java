package com.codeaudit.code_audit_backend.audit.knowledge;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogRecord;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentOutcome;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentRequest;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentRuntime;
import com.codeaudit.code_audit_backend.audit.knowledge.ProjectKnowledgeDistillService.DistillResult;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.model.EntryPatrolResult;
import com.codeaudit.code_audit_backend.model.ProjectKnowledge;
import com.codeaudit.code_audit_backend.model.VulnerabilityAuditPath;
import com.codeaudit.code_audit_backend.repository.EntryPatrolResultRepository;
import com.codeaudit.code_audit_backend.repository.ProjectKnowledgeRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityAuditPathRepository;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.util.StringUtils;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeReplaySupport.FIXTURES;
import static com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeReplaySupport.FILE_UUIDS;
import static com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeReplaySupport.artifactDir;
import static com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeReplaySupport.pathOf;
import static com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeReplaySupport.readJsonLines;
import static com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeReplaySupport.resource;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 真实链路回放。方案 §9.0 前置验证调用模型时用的是离线脚本产出的提示词；这里回放的是实现本身：
 * 库内只读导出的巡检行 / 已审缺陷 / 路径行 → {@link ProjectKnowledgeDistillService}（仓储用导出数据代替）
 * → 语料构建 → 录制的模型回答 → 证据在真实代码包里定位 → 守门 → 入库判定与事件。
 * 只有模型调用被换成录制结果。
 *
 * <p>只在命令行指定了导出目录时运行（导出格式见 {@link KnowledgeReplaySupport}）：</p>
 *
 * <pre>
 *   -Dknowledge.replay.corpusDir=&lt;目录&gt;   每个 &lt;projectId&gt; 子目录含 patrol / defects / paths / representatives 四个 .jsonl
 *   -Dknowledge.replay.p&lt;projectId&gt;=&lt;代码包目录&gt;   缺项目只回放语料，不做证据定位
 * </pre>
 */
class KnowledgeRealChainReplayTest {

    @Test
    void recordedAnswersPassTheRealGateOnRealArtifacts() throws IOException {
        File corpus = corpusDir();
        for (Long projectId : new Long[]{72L, 235L}) {
            String artifactDir = artifactDir(projectId);
            Assumptions.assumeTrue(artifactDir != null, "未指定项目 " + projectId + " 的代码包目录");
            Chain chain = Chain.build(projectId, new File(corpus, Long.toString(projectId)), artifactDir,
                    FIXTURES.get(projectId));
            try {
                DistillResult result = chain.service.distill(projectId, "replay", true);
                Map<String, Object> details = chain.event().getDetails();

                assertEquals("ACCEPTED", result.getOutcome(), result.getMessage());
                assertEquals(10, result.getFactCount());
                // 两份录制回答各有 1 条全制品范围的缺失断言（72 第 9 条、235 第 8 条）：守门拒收，其余入库
                assertEquals(9, result.getAcceptedCount(), "入库数：" + details.get("items"));
                assertEquals(1, result.getFilteredCount());
                assertEquals(Integer.valueOf(1), result.getReasons().get("REJECT_EVALUATIVE"));
                assertEquals(9, chain.stored.size());
                for (ProjectKnowledge row : chain.stored) {
                    assertEquals(ProjectKnowledge.Status.ACTIVE, row.getStatus());
                    assertEquals(ProjectKnowledge.Origin.AGENT_DISTILL, row.getOrigin());
                    assertTrue(StringUtils.hasText(row.getSourceFile()), "入库行缺少来源文件：" + row.getTitle());
                    assertTrue(StringUtils.hasText(row.getFileHash()), "入库行缺少指纹：" + row.getTitle());
                }
                // 蒸馏请求不带 projectId（跳过 RAG）
                assertNull(chain.request.getProjectId());
                assertTrue(JSON.toJSONString(details).length() <= 8000, "事件明细超过落库上限");

                report("real-chain-replay", projectId, chain, details, result);
                for (ProjectKnowledge row : chain.stored) {
                    System.out.println("      + " + row.getTitle() + "  ->  " + row.getSourceFile());
                }
            } finally {
                chain.service.shutdown();
            }
        }
    }

    @Test
    void corpusIsBuiltFromRealRowsOfEveryExportedProject() throws IOException {
        File corpus = corpusDir();
        File[] projects = corpus.listFiles(File::isDirectory);
        assertTrue(projects != null && projects.length > 0, "导出目录下没有项目子目录：" + corpus);
        Arrays.sort(projects);
        int replayed = 0;
        for (File project : projects) {
            long projectId = Long.parseLong(project.getName());
            String artifactDir = artifactDir(projectId);
            if (artifactDir == null || !FILE_UUIDS.containsKey(projectId)) {
                System.out.println("[real-corpus-replay] 跳过项目 " + projectId + "（没有代码包目录或 file_uuid）");
                continue;
            }
            Chain chain = Chain.build(projectId, project, artifactDir, null);
            try {
                // 模型回答用空的 facts：只看语料与提示词，不产生入库
                DistillResult result = chain.service.distill(projectId, "replay", true);
                assertEquals("NO_FACTS", result.getOutcome(), result.getMessage());
                Map<String, Object> details = chain.event().getDetails();
                int trackA = (Integer) details.get("trackAChars");
                int trackB = (Integer) details.get("trackBChars");
                assertTrue(trackA + trackB > 0, "语料为空");
                // 两轨合计不超过语料预算
                assertTrue(trackA + trackB <= KnowledgeCorpusDigester.DEFAULT_BUDGET_CHARS,
                        "语料超出预算：" + trackA + " + " + trackB);
                assertTrue(StringUtils.hasText(chain.request.getPrompt()));
                assertNull(chain.request.getProjectId());
                report("real-corpus-replay", projectId, chain, details, result);
            } finally {
                chain.service.shutdown();
            }
            replayed++;
        }
        assertTrue(replayed > 0, "没有任何项目被回放");
    }

    private static void report(String tag, long projectId, Chain chain, Map<String, Object> details,
                               DistillResult result) {
        System.out.println("[" + tag + "] projectId=" + projectId + " outcome=" + result.getOutcome()
                + " facts=" + result.getFactCount() + " accepted=" + result.getAcceptedCount()
                + " filtered=" + result.getFilteredCount() + " reasons=" + result.getReasons());
        System.out.println("      巡检 " + details.get("patrolRowsTotal") + " 行（剔除 " + details.get("patrolRowsFilteredOut")
                + "，入选 " + details.get("trackARows") + " 行 / " + details.get("trackAChars") + " 字）"
                + "｜路径 " + details.get("trackBDefects") + " 条缺陷 → " + details.get("trackBRows") + " 行 / "
                + details.get("trackBChars") + " 字（带结论 " + details.get("concludedDefects") + "，进入 "
                + details.get("auditedDefects") + "；去重 " + details.get("dedupRows") + "，代表路径缺失 "
                + details.get("representativeMissing") + "）"
                + "｜提示词 " + chain.request.getPrompt().length() + " 字"
                + "｜证据 " + details.get("evidenceVerified") + " / " + details.get("evidenceTotal") + " 可定位"
                + "｜事件明细 " + JSON.toJSONString(details).length() + " 字");
    }

    private static File corpusDir() {
        String dir = pathOf("knowledge.replay.corpusDir");
        Assumptions.assumeTrue(dir != null, "未指定语料导出目录（-Dknowledge.replay.corpusDir）");
        File corpus = new File(dir);
        assertTrue(corpus.isDirectory(), "语料导出目录不存在：" + dir);
        return corpus;
    }

    /** 一个项目的一次回放所需的全部装配；模型调用返回录制回答（或空的 facts）。 */
    private static final class Chain {
        ProjectKnowledgeDistillService service;
        AiAuditLogService logService;
        NativeAgentRequest request;
        final List<ProjectKnowledge> stored = new ArrayList<ProjectKnowledge>();

        static Chain build(long projectId, File dir, String artifactDir, String fixture) throws IOException {
            final Chain chain = new Chain();
            List<VulnerabilityDTO> defects = readJsonLines(new File(dir, "defects.jsonl"), VulnerabilityDTO.class);
            final List<VulnerabilityAuditPath> paths =
                    readJsonLines(new File(dir, "paths.jsonl"), VulnerabilityAuditPath.class);
            final List<VulnerabilityAuditPath> representatives =
                    readJsonLines(new File(dir, "representatives.jsonl"), VulnerabilityAuditPath.class);
            final JSONObject recorded = fixture == null ? null : JSON.parseObject(resource(fixture));

            VulnerabilityService vulnerabilityService = mock(VulnerabilityService.class);
            when(vulnerabilityService.getVulnerabilitiesByProjectId(projectId)).thenReturn(defects);
            VulnerabilityAuditPathRepository pathRepository = mock(VulnerabilityAuditPathRepository.class);
            when(pathRepository.findVulnerabilityIdsWithResult(anyCollection())).thenAnswer(invocation -> {
                // 与仓储查询同口径：active 且结果非空；只回 ID，顺序无关（服务按缺陷的新旧排序）
                Collection<Long> ids = invocation.getArgument(0);
                Set<Long> withResult = new LinkedHashSet<Long>();
                for (VulnerabilityAuditPath path : paths) {
                    if (ids.contains(path.getVulnerabilityId()) && StringUtils.hasText(path.getAiAuditResult())) {
                        withResult.add(path.getVulnerabilityId());
                    }
                }
                return new ArrayList<Long>(withResult);
            });
            when(pathRepository.findByVulnerabilityIdInAndActiveTrueOrderByVulnerabilityIdAscPathIndexAscIdAsc(
                    anyCollection())).thenAnswer(invocation -> {
                Collection<Long> ids = invocation.getArgument(0);
                List<VulnerabilityAuditPath> rows = new ArrayList<VulnerabilityAuditPath>();
                for (VulnerabilityAuditPath path : paths) {
                    if (ids.contains(path.getVulnerabilityId())) {
                        rows.add(path);
                    }
                }
                return rows;
            });
            when(pathRepository.findAllById(anyCollection())).thenAnswer(invocation -> {
                Collection<Long> ids = invocation.getArgument(0);
                List<VulnerabilityAuditPath> rows = new ArrayList<VulnerabilityAuditPath>();
                for (VulnerabilityAuditPath representative : representatives) {
                    if (ids.contains(representative.getId())) {
                        rows.add(representative);
                    }
                }
                return rows;
            });
            EntryPatrolResultRepository patrolRepository = mock(EntryPatrolResultRepository.class);
            when(patrolRepository.findLatestSuccessJobResultsByProject(eq(projectId), anyCollection()))
                    .thenReturn(readJsonLines(new File(dir, "patrol.jsonl"), EntryPatrolResult.class));
            ProjectConfigService configService = mock(ProjectConfigService.class);
            ProjectConfigDTO config = new ProjectConfigDTO();
            config.setFileUuid(FILE_UUIDS.get(projectId));
            when(configService.getProjectConfigByProjectId(projectId)).thenReturn(config);
            NativeAgentRuntime runtime = mock(NativeAgentRuntime.class);
            when(runtime.run(any(NativeAgentRequest.class), isNull())).thenAnswer(invocation -> {
                chain.request = invocation.getArgument(0);
                NativeAgentOutcome outcome = new NativeAgentOutcome();
                outcome.setFullAnswer(recorded == null ? "{\"facts\":[]}" : recorded.getString("answer"));
                outcome.setModel(recorded == null ? "replay" : recorded.getString("model"));
                JSONObject usage = recorded == null ? null : recorded.getJSONObject("usage");
                outcome.setTokensIn(usage == null ? 0L : usage.getLongValue("promptTokens"));
                outcome.setTokensOut(usage == null ? 0L : usage.getLongValue("completionTokens"));
                outcome.setLlmCalls(1);
                return outcome;
            });
            ProjectKnowledgeRepository knowledgeRepository = mock(ProjectKnowledgeRepository.class);
            when(knowledgeRepository.save(any(ProjectKnowledge.class))).thenAnswer(invocation -> {
                chain.stored.add(invocation.getArgument(0));
                return invocation.getArgument(0);
            });
            chain.logService = mock(AiAuditLogService.class);
            chain.service = new ProjectKnowledgeDistillService(vulnerabilityService, chain.logService, runtime,
                    new ProjectKnowledgeService(knowledgeRepository), patrolRepository, configService, pathRepository,
                    null);
            ReflectionTestUtils.setField(chain.service, "uploadFilePath", artifactDir);
            chain.service.setEnabled(true);
            return chain;
        }

        /** 蒸馏落下的那一条 KNOWLEDGE_DISTILL_COMPLETED 事件。 */
        AiAuditLogRecord event() {
            ArgumentCaptor<AiAuditLogRecord> captor = ArgumentCaptor.forClass(AiAuditLogRecord.class);
            verify(logService).record(captor.capture());
            return captor.getValue();
        }
    }
}
