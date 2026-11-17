package com.codeaudit.code_audit_backend.audit.knowledge;

import com.alibaba.fastjson2.JSON;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogEventType;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogRecord;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentOutcome;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentRequest;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentRuntime;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.model.EntryPatrolResult;
import com.codeaudit.code_audit_backend.model.ProjectKnowledge;
import com.codeaudit.code_audit_backend.repository.EntryPatrolResultRepository;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.utils.LogUtils;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * 批末知识蒸馏（工作流 D）：批次/巡检完成后的一次单轮 REPORT 场景 LLM 调用——
 * 从已审结论与巡检论证中提取可跨缺陷复用的架构描述性事实，守门后写入
 * {@link ProjectKnowledgeService}，供后续缺陷审计确定性注入（「理解一次、处处复用」）。
 *
 * <p>实现纪律逐项照 {@link com.codeaudit.code_audit_backend.audit.ai.debrief.AuditDebriefService}
 * （单轮 REPORT + 结构化解析 + 事件留痕 + 全量可选装配），守门纪律照
 * {@link com.codeaudit.code_audit_backend.audit.patrol.coverage.PatrolMemoryService}
 * （只加速不裁决、失败静默）。写入守门见 {@link ProjectKnowledgeService#record}：
 * 评价性用语拒收、蒸馏知识必带证据；本服务额外校验证据文件在当前制品中存在，
 * 并在可读时绑定内容指纹（fileHash，新扫描后供失效判定）。</p>
 */
@Service
@Slf4j
public class ProjectKnowledgeDistillService {

    private static final int MAX_DEFECTS = 50;
    private static final int MAX_PATROL_ROWS = 40;
    private static final int MAX_FACTS_PER_RUN = 20;

    @Value("${ai.audit.knowledge-distill.enabled:false}")
    private boolean enabled;

    @Value("${uploadFilePath:}")
    private String uploadFilePath;

    private final VulnerabilityService vulnerabilityService;
    private final AiAuditLogService aiAuditLogService;
    private final NativeAgentRuntime nativeAgentRuntime;
    private final ProjectKnowledgeService projectKnowledgeService;
    private final EntryPatrolResultRepository entryPatrolResultRepository;
    private final ProjectConfigService projectConfigService;

    /** 蒸馏专用单线程（队列 2、满即丢弃——批末低频任务，无需并发）。 */
    private final ThreadPoolExecutor distillExecutor = new ThreadPoolExecutor(
            0, 1, 60L, TimeUnit.SECONDS,
            new LinkedBlockingQueue<Runnable>(2),
            new ThreadPoolExecutor.DiscardPolicy());

    public ProjectKnowledgeDistillService(
            @Autowired(required = false) VulnerabilityService vulnerabilityService,
            @Autowired(required = false) AiAuditLogService aiAuditLogService,
            @Autowired(required = false) NativeAgentRuntime nativeAgentRuntime,
            @Autowired(required = false) ProjectKnowledgeService projectKnowledgeService,
            @Autowired(required = false) EntryPatrolResultRepository entryPatrolResultRepository,
            @Autowired(required = false) ProjectConfigService projectConfigService) {
        this.vulnerabilityService = vulnerabilityService;
        this.aiAuditLogService = aiAuditLogService;
        this.nativeAgentRuntime = nativeAgentRuntime;
        this.projectKnowledgeService = projectKnowledgeService;
        this.entryPatrolResultRepository = entryPatrolResultRepository;
        this.projectConfigService = projectConfigService;
    }

    public boolean isEnabled() {
        return enabled;
    }

    /** 测试缝：单测翻转开关（生产经 @Value 注入）。 */
    void setEnabled(boolean value) {
        this.enabled = value;
    }

    /** 批末异步触发（静默失败——蒸馏是加速器不是依赖，不阻塞批次主流程）。 */
    public void triggerAsync(Long projectId) {
        if (!enabled || projectId == null || nativeAgentRuntime == null
                || projectKnowledgeService == null) {
            return;
        }
        try {
            distillExecutor.submit(new Runnable() {
                @Override
                public void run() {
                    try {
                        Map<String, Object> result = distill(projectId);
                        log.info("[KnowledgeDistill] 批末蒸馏完成 projectId={} accepted={} filtered={}",
                                projectId, result.get("accepted"), result.get("filtered"));
                    } catch (Exception e) {
                        log.warn("[KnowledgeDistill] 批末蒸馏失败（忽略）projectId={} reason={}",
                                projectId, e.getMessage());
                    }
                }
            });
        } catch (Exception e) {
            log.warn("[KnowledgeDistill] 蒸馏任务提交失败 projectId={}：{}", projectId, e.getMessage());
        }
    }

    /** 同步执行（供触发器与测试）：收集语料 → 单轮蒸馏 → 守门入库 → 事件留痕。 */
    public Map<String, Object> distill(Long projectId) {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        body.put("projectId", projectId);
        List<VulnerabilityDTO> audited = collectAudited(projectId);
        List<EntryPatrolResult> patrolRows = collectPatrolRows(projectId);
        body.put("corpus", audited.size() + patrolRows.size());
        if (audited.isEmpty() && patrolRows.isEmpty()) {
            throw new IllegalArgumentException("该项目暂无可蒸馏语料（无已审结论与巡检结果）");
        }
        if (nativeAgentRuntime == null || projectKnowledgeService == null) {
            throw new IllegalStateException("自建 Agent 或知识服务未装配，蒸馏不可用");
        }
        String prompt = buildPrompt(projectId, audited, patrolRows);
        NativeAgentOutcome outcome =
                nativeAgentRuntime.run(NativeAgentRequest.report(prompt, projectId), null);
        if (outcome == null || !StringUtils.hasText(outcome.getFullAnswer())) {
            recordEvent(projectId, false, 0, 0, 0, 0, 0,
                    outcome != null && StringUtils.hasText(outcome.getError())
                            ? outcome.getError() : "empty-answer");
            throw new IllegalStateException("蒸馏模型未返回内容");
        }
        KnowledgeDistillAnswer answer = KnowledgeDistillAnswerParser.parse(outcome.getFullAnswer());
        ArtifactIndex artifact = ArtifactIndex.open(uploadFilePath, resolveFileUuid(projectId));

        int accepted = 0;
        int filtered = 0;
        List<Map<String, Object>> items = new ArrayList<Map<String, Object>>();
        for (int i = 0; i < answer.getFacts().size() && i < MAX_FACTS_PER_RUN; i++) {
            KnowledgeDistillAnswer.DistillFact fact = answer.getFacts().get(i);
            // 证据文件必须在当前制品中存在（LLM 编造路径在守门层拦截）
            if (fact.getEvidence().isEmpty() || !artifact.containsAny(evidenceFiles(fact))) {
                filtered++;
                continue;
            }
            ProjectKnowledge knowledge = toKnowledge(projectId, fact, artifact);
            boolean recorded = projectKnowledgeService.record(knowledge);
            if (recorded) {
                accepted++;
            } else {
                filtered++;
            }
            Map<String, Object> item = new LinkedHashMap<String, Object>();
            item.put("title", knowledge.getTitle());
            item.put("kind", knowledge.getKind().name());
            item.put("accepted", recorded);
            items.add(item);
        }
        body.put("factCount", answer.getFacts().size());
        body.put("accepted", accepted);
        body.put("filtered", filtered);
        body.put("items", items);
        body.put("rawAnswer", outcome.getFullAnswer());
        body.put("model", outcome.getModel());
        recordEvent(projectId, true, answer.getFacts().size(), accepted, filtered,
                outcome.getTokensIn(), outcome.getTokensOut(), null);
        return body;
    }

    // ── 语料收集 ──────────────────────────────────────────────

    private List<VulnerabilityDTO> collectAudited(Long projectId) {
        List<VulnerabilityDTO> audited = new ArrayList<VulnerabilityDTO>();
        if (vulnerabilityService == null) {
            return audited;
        }
        List<VulnerabilityDTO> all = vulnerabilityService.getVulnerabilitiesByProjectId(projectId);
        if (all == null) {
            return audited;
        }
        for (int i = all.size() - 1; i >= 0 && audited.size() < MAX_DEFECTS; i--) {
            VulnerabilityDTO v = all.get(i);
            if (v != null && StringUtils.hasText(v.getAiAuditConclusion())) {
                audited.add(v);
            }
        }
        return audited;
    }

    private List<EntryPatrolResult> collectPatrolRows(Long projectId) {
        if (entryPatrolResultRepository == null) {
            return new ArrayList<EntryPatrolResult>();
        }
        try {
            List<EntryPatrolResult> rows =
                    entryPatrolResultRepository.findLatestJobResultsByProject(projectId);
            if (rows == null || rows.size() <= MAX_PATROL_ROWS) {
                return rows == null ? new ArrayList<EntryPatrolResult>() : rows;
            }
            return new ArrayList<EntryPatrolResult>(rows.subList(0, MAX_PATROL_ROWS));
        } catch (Exception e) {
            log.warn("[KnowledgeDistill] 巡检语料读取失败（按空继续）projectId={}：{}",
                    projectId, e.getMessage());
            return new ArrayList<EntryPatrolResult>();
        }
    }

    // ── 提示词 ──────────────────────────────────────────────

    private String buildPrompt(Long projectId, List<VulnerabilityDTO> audited,
                               List<EntryPatrolResult> patrolRows) {
        StringBuilder sb = new StringBuilder();
        sb.append("你是项目知识蒸馏器。以下是同一项目的缺陷审计判定与入口巡检论证清单。")
                .append("请从中提取可跨缺陷复用的「项目架构事实」——鉴权发生在哪一层哪个类、")
                .append("会话身份如何取得、金额/角色等安全值由服务端哪里派生、哪些控制已被论证有效。")
                .append("这些事实将作为背景注入该项目后续的缺陷审计，帮助快速定位，不参与裁决。\n");
        sb.append("硬纪律：\n");
        sb.append("1. 每条事实必须给出 file:line 证据引用，file 必须取自清单中出现的文件路径，不得编造。\n");
        sb.append("2. 只描述「是什么/在哪里/如何实现」；禁止任何评价性表述（如：存在漏洞、疑似、")
                .append("薄弱、完备、不安全、风险高）——评价与结论属于缺陷台账，不属于知识。\n");
        sb.append("3. 只输出一个 JSON 对象（无 markdown 围栏、无多余文字）：\n");
        sb.append("{\"facts\":[{\"kind\":\"ARCH_FACT|PATTERN_OBSERVATION\",\"title\":\"简短标题\",")
                .append("\"content\":\"事实描述\",\"evidence\":[{\"file\":\"路径\",\"line\":行号,")
                .append("\"quote\":\"引文(≤80字)\"}],\"confidence\":0.0}]}\n");
        sb.append("4. facts 最多 10 条，只收多个缺陷可共用的项目级事实；没有可提取的输出 {\"facts\":[]}。\n\n");
        sb.append("项目 ID：").append(projectId).append('\n');
        if (!audited.isEmpty()) {
            sb.append("\n—— 缺陷审计判定（").append(audited.size()).append(" 条）——\n");
            for (VulnerabilityDTO v : audited) {
                sb.append("- #").append(v.getId());
                if (StringUtils.hasText(v.getType())) {
                    sb.append(' ').append(clip(v.getType(), 40));
                }
                if (StringUtils.hasText(v.getFile())) {
                    sb.append(" | ").append(clip(v.getFile(), 80));
                }
                if (StringUtils.hasText(v.getMethodName())) {
                    sb.append('#').append(clip(v.getMethodName(), 40));
                }
                sb.append(" | 判定：").append(clip(v.getAiAuditConclusion(), 40));
                if (StringUtils.hasText(v.getAiAuditResult())) {
                    sb.append(" | ").append(clip(v.getAiAuditResult().replaceAll("\\s+", " "), 120));
                }
                sb.append('\n');
            }
        }
        if (!patrolRows.isEmpty()) {
            sb.append("\n—— 入口巡检论证（").append(patrolRows.size()).append(" 行）——\n");
            for (EntryPatrolResult row : patrolRows) {
                sb.append("- ");
                if (StringUtils.hasText(row.getRoute())) {
                    sb.append(row.getRoute());
                } else if (StringUtils.hasText(row.getFilePath())) {
                    sb.append(clip(row.getFilePath(), 80));
                    if (StringUtils.hasText(row.getMethodName())) {
                        sb.append('#').append(clip(row.getMethodName(), 30));
                    }
                }
                sb.append(" | 类目：").append(row.getCategory() != null ? row.getCategory() : "-");
                sb.append(" | verdict：").append(row.getVerdict() != null ? row.getVerdict() : "-");
                if (StringUtils.hasText(row.getAuthzPresent())) {
                    sb.append(" | authz_present=").append(row.getAuthzPresent());
                }
                if (StringUtils.hasText(row.getLayersJson())) {
                    sb.append(" | layers=").append(clip(row.getLayersJson(), 60));
                }
                if (StringUtils.hasText(row.getRiskEvidence())) {
                    sb.append(" | ").append(clip(row.getRiskEvidence().replaceAll("\\s+", " "), 120));
                }
                sb.append('\n');
            }
        }
        return sb.toString();
    }

    // ── 守门辅助 ──────────────────────────────────────────────

    private ProjectKnowledge toKnowledge(Long projectId, KnowledgeDistillAnswer.DistillFact fact,
                                         ArtifactIndex artifact) {
        ProjectKnowledge knowledge = new ProjectKnowledge();
        knowledge.setProjectId(projectId);
        knowledge.setKind(resolveKind(fact.getKind()));
        knowledge.setTitle(fact.getTitle());
        knowledge.setContent(fact.getContent());
        knowledge.setEvidenceRefs(JSON.toJSONString(fact.getEvidence()));
        knowledge.setOrigin(ProjectKnowledge.Origin.AGENT_DISTILL);
        knowledge.setScanFileUuid(resolveFileUuid(projectId));
        knowledge.setConfidence(fact.getConfidence());
        String sourceFile = fact.getEvidence().isEmpty() ? null : fact.getEvidence().get(0).getFile();
        knowledge.setSourceFile(sourceFile);
        knowledge.setFileHash(artifact.hashOf(sourceFile));
        return knowledge;
    }

    private static List<String> evidenceFiles(KnowledgeDistillAnswer.DistillFact fact) {
        List<String> files = new ArrayList<String>();
        for (KnowledgeDistillAnswer.EvidenceRef ref : fact.getEvidence()) {
            if (ref != null && ref.getFile() != null) {
                files.add(ref.getFile());
            }
        }
        return files;
    }

    private static ProjectKnowledge.Kind resolveKind(String kind) {
        if ("PATTERN_OBSERVATION".equalsIgnoreCase(kind)) {
            return ProjectKnowledge.Kind.PATTERN_OBSERVATION;
        }
        if ("AUTHZ_CONTROL".equalsIgnoreCase(kind)) {
            return ProjectKnowledge.Kind.AUTHZ_CONTROL;
        }
        return ProjectKnowledge.Kind.ARCH_FACT;
    }

    private String resolveFileUuid(Long projectId) {
        if (projectConfigService == null) {
            return null;
        }
        try {
            ProjectConfigDTO config = projectConfigService.getProjectConfigByProjectId(projectId);
            return config != null && config.getFileUuid() != null
                    ? config.getFileUuid().trim() : null;
        } catch (Exception e) {
            return null;
        }
    }

    private void recordEvent(Long projectId, boolean success, int factCount, int accepted,
                             int filtered, long tokensIn, long tokensOut, String error) {
        if (aiAuditLogService == null) {
            return;
        }
        try {
            AiAuditLogRecord record = AiAuditLogRecord.of(
                            AiAuditLogEventType.KNOWLEDGE_DISTILL_COMPLETED,
                            success ? AiAuditLogEventType.STATUS_SUCCESS : AiAuditLogEventType.STATUS_FAILED)
                    .operator(LogUtils.resolveUsername())
                    .projectId(projectId)
                    .detail("factCount", Integer.valueOf(factCount))
                    .detail("accepted", Integer.valueOf(accepted))
                    .detail("filtered", Integer.valueOf(filtered))
                    .detail("tokensIn", Long.valueOf(tokensIn))
                    .detail("tokensOut", Long.valueOf(tokensOut));
            if (error != null) {
                record = record.detail("error", error);
            }
            aiAuditLogService.record(record);
        } catch (Exception e) {
            log.warn("[KnowledgeDistill] 事件留痕失败 projectId={}：{}", projectId, e.getMessage());
        }
    }

    private static String clip(String text, int max) {
        if (text == null || text.length() <= max) {
            return text;
        }
        return text.substring(0, max) + "…";
    }

    /** 制品索引：证据文件存在性判定 + 内容指纹（zip 直读；目录制品按文件系统判）。 */
    static final class ArtifactIndex {
        private final Set<String> entryNames = new HashSet<String>();
        private final Path artifactPath;

        private ArtifactIndex(Path artifactPath) {
            this.artifactPath = artifactPath;
        }

        static ArtifactIndex open(String uploadFilePath, String fileUuid) {
            ArtifactIndex index = new ArtifactIndex(
                    fileUuid == null ? null : Paths.get(uploadFilePath, fileUuid));
            if (index.artifactPath != null && Files.isRegularFile(index.artifactPath)) {
                try {
                    ZipFile zip = new ZipFile(index.artifactPath.toFile());
                    try {
                        java.util.Enumeration<? extends ZipEntry> entries = zip.entries();
                        while (entries.hasMoreElements()) {
                            ZipEntry entry = entries.nextElement();
                            if (!entry.isDirectory()) {
                                index.entryNames.add(normalize(entry.getName()));
                            }
                        }
                    } finally {
                        zip.close();
                    }
                } catch (Exception e) {
                    // 索引构建失败：存在性判定降级为「通过」（后续 record 守门仍兜底）
                }
            }
            return index;
        }

        /** 任一证据文件存在于制品（zip 枚举或目录文件系统）；索引不可用时不拦截。 */
        boolean containsAny(List<String> files) {
            if (entryNames.isEmpty() && (artifactPath == null
                    || !Files.isDirectory(artifactPath))) {
                return true;
            }
            for (String file : files) {
                String normalized = normalize(file);
                if (entryNames.contains(normalized)) {
                    return true;
                }
                if (artifactPath != null && Files.isRegularFile(artifactPath.resolve(normalized))) {
                    return true;
                }
            }
            return false;
        }

        /** 内容指纹（SHA-256，zip 条目或目录文件）；不可读返回 null（条目不参与指纹失效）。 */
        String hashOf(String file) {
            if (file == null || artifactPath == null) {
                return null;
            }
            try {
                byte[] bytes;
                if (Files.isRegularFile(artifactPath)) {
                    ZipFile zip = new ZipFile(artifactPath.toFile());
                    try {
                        ZipEntry entry = zip.getEntry(normalize(file));
                        if (entry == null) {
                            for (String name : entryNames) {
                                if (name.endsWith("/" + normalize(file)) || normalize(file).endsWith("/" + name)) {
                                    entry = zip.getEntry(name);
                                    break;
                                }
                            }
                        }
                        if (entry == null) {
                            return null;
                        }
                        bytes = readAll(zip.getInputStream(entry), 512 * 1024);
                    } finally {
                        zip.close();
                    }
                } else {
                    Path resolved = artifactPath.resolve(normalize(file));
                    if (!Files.isRegularFile(resolved)) {
                        return null;
                    }
                    bytes = Files.readAllBytes(resolved);
                }
                MessageDigest digest = MessageDigest.getInstance("SHA-256");
                StringBuilder sb = new StringBuilder();
                for (byte b : digest.digest(bytes)) {
                    sb.append(String.format("%02x", b));
                }
                return sb.toString();
            } catch (Exception e) {
                return null;
            }
        }

        private static byte[] readAll(java.io.InputStream in, int maxBytes) throws java.io.IOException {
            java.io.ByteArrayOutputStream buffer = new java.io.ByteArrayOutputStream();
            byte[] chunk = new byte[4096];
            int n;
            int total = 0;
            while ((n = in.read(chunk)) > 0 && total < maxBytes) {
                int write = Math.min(n, maxBytes - total);
                buffer.write(chunk, 0, write);
                total += write;
            }
            in.close();
            return buffer.toByteArray();
        }

        private static String normalize(String path) {
            String p = path.trim().replace('\\', '/');
            while (p.startsWith("./")) {
                p = p.substring(2);
            }
            return p;
        }
    }
}
