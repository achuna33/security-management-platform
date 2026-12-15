package com.codeaudit.code_audit_backend.audit.knowledge;

import com.codeaudit.code_audit_backend.model.ProjectKnowledge;
import com.codeaudit.code_audit_backend.repository.ProjectKnowledgeRepository;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.List;
import java.util.function.Function;

/**
 * 项目知识库服务（工作流 C/D 的事实层）。
 *
 * <p>职责：①渲染确定性注入段 {@link #activeFactsSegment}（后续缺陷审计 prompt 的
 * 头部背景位——「理解一次、处处复用」，替代每缺陷重新全仓检索；受注入开关
 * {@code ai.audit.knowledge.inject-enabled} 控制）；②守门写入 {@link #record}
 * （内容守门、AGENT_DISTILL 必带证据、同键就地覆盖、每项目有界）；③失效
 * {@link #markStaleIfSourceChanged}（新扫描后 sourceFile 指纹不符的知识置 STALE，不再注入）
 * 与 {@link #markStaleByGuard}（守门规则收紧后的存量回扫）。</p>
 *
 * <p>纪律照 {@link com.codeaudit.code_audit_backend.audit.patrol.coverage.PatrolMemoryService}：
 * 知识只加速不裁决（注入段文案显式声明「与当前调用链证据冲突时以调用链为准」）；
 * 写入失败不阻塞主流程（知识是加速器不是依赖）；repository 缺席（分离部署未装配）
 * 时全部优雅降级为无操作。</p>
 */
@Service
@Slf4j
public class ProjectKnowledgeService {

    /** 注入段条数上限：注入的是头部高密度短列表，宁少勿滥。 */
    private static final int MAX_INJECT_ITEMS = 15;
    /** 单条注入长度上限。 */
    private static final int MAX_ITEM_CHARS = 200;
    /** 单条存储正文上限（入库时裁剪）。 */
    private static final int MAX_CONTENT_CHARS = 800;
    /** 每项目条数上限（超出先逐 STALE 后逐最旧 ACTIVE 淘汰）。 */
    private static final int MAX_ENTRIES_PER_PROJECT = 200;

    /** 注入开关：关闭后已有知识不再进入任何审计提示词（回滚与对照测量用）。 */
    @Value("${ai.audit.knowledge.inject-enabled:true}")
    private boolean injectEnabled = true;

    private final ProjectKnowledgeRepository repository;

    public ProjectKnowledgeService(
            @Autowired(required = false) ProjectKnowledgeRepository repository) {
        this.repository = repository;
    }

    public boolean isInjectEnabled() {
        return injectEnabled;
    }

    /** 测试缝：单测翻转注入开关（生产经 @Value 注入）。 */
    void setInjectEnabled(boolean value) {
        this.injectEnabled = value;
    }

    /**
     * 渲染 ACTIVE 知识注入段；注入关闭/无知识/未装配/异常返回 null（调用方按「不注入」处理）。
     */
    public String activeFactsSegment(Long projectId) {
        if (!injectEnabled || repository == null || projectId == null) {
            return null;
        }
        try {
            List<ProjectKnowledge> active =
                    repository.findByProjectIdAndStatusOrderByUpdatedAtDesc(projectId, ProjectKnowledge.Status.ACTIVE);
            if (active == null || active.isEmpty()) {
                return null;
            }
            StringBuilder sb = new StringBuilder();
            sb.append("【项目调查材料（历史来源尚未绑定当前审计，不证明当前入口的控制、政策或有效性；与当前调用链证据冲突时，以调用链为准）】\n");
            int items = 0;
            for (ProjectKnowledge knowledge : active) {
                if (items >= MAX_INJECT_ITEMS) {
                    break;
                }
                if (knowledge == null || knowledge.getContent() == null
                        || knowledge.getContent().trim().isEmpty()) {
                    continue;
                }
                items++;
                sb.append(items).append(". [").append(kindLabel(knowledge.getKind()))
                        .append('|').append(originLabel(knowledge.getOrigin())).append("] ")
                        .append(knowledge.getTitle()).append("：")
                        .append(knowledge.getKind() == ProjectKnowledge.Kind.AUTHZ_CONTROL
                                ? "[来源未绑定，仅作历史检索线索] " : "")
                        .append(KnowledgeContentGuard.clip(knowledge.getContent().trim(), MAX_ITEM_CHARS))
                        .append('\n');
            }
            return items == 0 ? null : sb.toString();
        } catch (Exception e) {
            log.warn("[ProjectKnowledge] 注入段渲染失败（按不注入继续）projectId={}: {}",
                    projectId, e.getMessage());
            return null;
        }
    }

    /**
     * 守门写入：内容守门（评价性用语、缺失断言、链路叙事、全局缺失，见 {@link KnowledgeContentGuard}）
     * 拒收；AGENT_DISTILL 必带有效证据引用；同 (projectId, kind, title) 就地覆盖（更新内容与状态回 ACTIVE）；
     * 超出项目配额先淘汰最旧 STALE，再淘汰最旧 ACTIVE。
     *
     * @return true=已入库/已覆盖；false=被守门拒收或未装配
     */
    public boolean record(ProjectKnowledge entry) {
        if (repository == null || entry == null
                || entry.getProjectId() == null || entry.getKind() == null) {
            return false;
        }
        try {
            if (entry.getTitle() == null || entry.getTitle().trim().isEmpty()
                    || entry.getContent() == null || entry.getContent().trim().isEmpty()) {
                return false;
            }
            String title = KnowledgeContentGuard.clip(entry.getTitle().trim(), 190);
            String content = entry.getContent().trim();
            KnowledgeContentGuard.Verdict verdict = KnowledgeContentGuard.evaluate(title, content);
            if (verdict.isRejected()) {
                log.info("[ProjectKnowledge] 拒收（{}）projectId={} kind={} title={}",
                        verdict.summary(), entry.getProjectId(), entry.getKind(), title);
                return false;
            }
            if (entry.getOrigin() == ProjectKnowledge.Origin.AGENT_DISTILL
                    && !KnowledgeContentGuard.hasValidEvidence(entry.getEvidenceRefs())) {
                log.info("[ProjectKnowledge] 拒收（蒸馏知识缺有效证据引用）projectId={} title={}",
                        entry.getProjectId(), title);
                return false;
            }
            content = KnowledgeContentGuard.clip(content, MAX_CONTENT_CHARS);

            ProjectKnowledge existing = repository
                    .findByProjectIdAndKindAndTitle(entry.getProjectId(), entry.getKind(), title)
                    .orElse(null);
            ProjectKnowledge saved = existing != null ? existing : new ProjectKnowledge();
            saved.setProjectId(entry.getProjectId());
            saved.setKind(entry.getKind());
            saved.setTitle(title);
            saved.setContent(content);
            saved.setEvidenceRefs(entry.getEvidenceRefs());
            saved.setSourceFile(entry.getSourceFile());
            saved.setFileHash(entry.getFileHash());
            saved.setOrigin(entry.getOrigin() != null ? entry.getOrigin() : ProjectKnowledge.Origin.DETERMINISTIC);
            saved.setScanFileUuid(entry.getScanFileUuid());
            saved.setConfidence(entry.getConfidence());
            saved.setStatus(ProjectKnowledge.Status.ACTIVE);
            repository.save(saved);
            evictOverflow(entry.getProjectId());
            return true;
        } catch (Exception e) {
            log.warn("[ProjectKnowledge] 写入失败（忽略——知识是加速器不是依赖）projectId={}: {}",
                    entry.getProjectId(), e.getMessage());
            return false;
        }
    }

    /**
     * 清掉项目已删除之后才写入的知识行。蒸馏是分钟级的异步任务：批末触发的蒸馏还在等模型时项目被删，
     * 项目删除的清理已经跑完，蒸馏回来照样入库——只能由写入方在写完后自己收拾。
     *
     * @return 删除的行数；未装配或删除失败为 0（失败只告警）
     */
    public int purgeProject(Long projectId) {
        if (repository == null || projectId == null) {
            return 0;
        }
        try {
            int deleted = repository.deleteByProjectId(projectId);
            if (deleted > 0) {
                log.warn("[ProjectKnowledge] 项目已删除，清掉其后写入的知识行 projectId={} count={}",
                        projectId, deleted);
            }
            return deleted;
        } catch (Exception e) {
            log.warn("[ProjectKnowledge] 清理已删除项目的知识行失败 projectId={}: {}", projectId, e.getMessage());
            return 0;
        }
    }

    /**
     * 指纹失效（通用形式）：对 ACTIVE 且有 sourceFile 的条目，用 currentHashResolver 取当前内容指纹，
     * 返回 null（文件缺失）或与 fileHash 不符即置 STALE。返回置 STALE 条数。
     * 扫描成功后的失效检查走 {@link #markStaleByEvidence}（解析器定位，含内嵌归档中的类）。
     */
    public int markStaleIfSourceChanged(Long projectId, Function<String, String> currentHashResolver) {
        if (repository == null || projectId == null || currentHashResolver == null) {
            return 0;
        }
        int staleCount = 0;
        try {
            List<ProjectKnowledge> candidates = repository
                    .findByProjectIdAndStatusAndSourceFileIsNotNull(projectId, ProjectKnowledge.Status.ACTIVE);
            for (ProjectKnowledge knowledge : candidates) {
                String currentHash = currentHashResolver.apply(knowledge.getSourceFile());
                boolean unchanged = currentHash != null && currentHash.equals(knowledge.getFileHash());
                if (!unchanged && knowledge.getFileHash() != null) {
                    // 指纹锚存在但源已变/已失：失效。无指纹锚（fileHash=null）的项目级汇总不判失效。
                    knowledge.setStatus(ProjectKnowledge.Status.STALE);
                    repository.save(knowledge);
                    staleCount++;
                }
            }
        } catch (Exception e) {
            log.warn("[ProjectKnowledge] 指纹失效检查失败 projectId={}: {}", projectId, e.getMessage());
        }
        return staleCount;
    }

    /**
     * 守门规则收紧后的存量回扫：对给定条目跑当前的内容守门，命中的置 STALE（不删除）。
     * 返回本次置 STALE 的条数；单条保存失败只跳过该条。
     */
    public int markStaleByGuard(Iterable<ProjectKnowledge> entries) {
        if (repository == null || entries == null) {
            return 0;
        }
        int staleCount = 0;
        for (ProjectKnowledge entry : entries) {
            if (entry == null || entry.getStatus() != ProjectKnowledge.Status.ACTIVE) {
                continue;
            }
            KnowledgeContentGuard.Verdict verdict =
                    KnowledgeContentGuard.evaluate(entry.getTitle(), entry.getContent());
            if (!verdict.isRejected()) {
                continue;
            }
            try {
                entry.setStatus(ProjectKnowledge.Status.STALE);
                repository.save(entry);
                staleCount++;
                log.info("[ProjectKnowledge] 回扫置 STALE（{}）projectId={} id={} title={}",
                        verdict.summary(), entry.getProjectId(), entry.getId(), entry.getTitle());
            } catch (Exception e) {
                log.warn("[ProjectKnowledge] 回扫置 STALE 失败（跳过该条）id={}: {}", entry.getId(), e.getMessage());
            }
        }
        return staleCount;
    }

    /**
     * 制品变化后的指纹失效（PR-4）：用 evidenceResolver 重新定位每条带证据的 ACTIVE 行的 evidenceRefs，
     * 没有任何一条证据可定位、或首条可定位证据的指纹与 fileHash 不符，即置 STALE。
     *旧行没有指纹锚（fileHash 为空）时：证据在当前制品里仍可定位就补上锚点（sourceFile / fileHash），
     * 下次制品变化即可比对；定位不到同样置 STALE。
     * DETERMINISTIC 汇总行是项目级结论，随制品变化直接置 STALE，待下次覆盖计算重新写入。
     * 不带证据的行无从核对，不动。
     *
     * @param checked 出参：{@code checked[0]} = 核对过的行数，{@code checked[1]} = 补上指纹锚的行数
     * @return 置 STALE 条数
     */
    public int markStaleByEvidence(Long projectId,
                                   Function<String, List<KnowledgeEvidenceResolver.Resolution>> evidenceResolver,
                                   int[] checked) {
        if (repository == null || projectId == null || evidenceResolver == null) {
            return 0;
        }
        int staleCount = 0;
        int checkedCount = 0;
        int boundCount = 0;
        try {
            List<ProjectKnowledge> candidates =
                    repository.findByProjectIdAndStatusOrderByUpdatedAtDesc(projectId, ProjectKnowledge.Status.ACTIVE);
            if (candidates == null) {
                return 0;
            }
            for (ProjectKnowledge knowledge : candidates) {
                if (knowledge == null) {
                    continue;
                }
                if (knowledge.getOrigin() == ProjectKnowledge.Origin.DETERMINISTIC) {
                    checkedCount++;
                    if (markStale(knowledge)) {
                        staleCount++;
                    }
                    continue;
                }
                List<String> files = KnowledgeContentGuard.evidenceFiles(knowledge.getEvidenceRefs());
                if (files.isEmpty()) {
                    continue;
                }
                checkedCount++;
                List<KnowledgeEvidenceResolver.Resolution> resolutions;
                try {
                    resolutions = evidenceResolver.apply(knowledge.getEvidenceRefs());
                } catch (Exception e) {
                    log.warn("[ProjectKnowledge] 证据重定位失败（按已失效处理）id={}: {}", knowledge.getId(), e.getMessage());
                    resolutions = java.util.Collections.<KnowledgeEvidenceResolver.Resolution>emptyList();
                }
                KnowledgeEvidenceResolver.Resolution verified = firstVerified(resolutions);
                if (verified == null) {
                    if (markStale(knowledge)) {
                        staleCount++;
                    }
                    continue;
                }
                if (knowledge.getFileHash() == null) {
                    knowledge.setSourceFile(verified.getSourceFile());
                    knowledge.setFileHash(verified.getSha256());
                    if (markStale(knowledge, ProjectKnowledge.Status.ACTIVE)) {
                        boundCount++;
                    }
                    continue;
                }
                if (!knowledge.getFileHash().equals(verified.getSha256()) && markStale(knowledge)) {
                    staleCount++;
                }
            }
        } catch (Exception e) {
            log.warn("[ProjectKnowledge] 指纹失效检查失败 projectId={}: {}", projectId, e.getMessage());
        } finally {
            if (checked != null && checked.length > 0) {
                checked[0] = checkedCount;
                if (checked.length > 1) {
                    checked[1] = boundCount;
                }
            }
        }
        return staleCount;
    }

    private static KnowledgeEvidenceResolver.Resolution firstVerified(
            List<KnowledgeEvidenceResolver.Resolution> resolutions) {
        if (resolutions == null) {
            return null;
        }
        for (KnowledgeEvidenceResolver.Resolution resolution : resolutions) {
            if (resolution != null && resolution.getStatus() == KnowledgeEvidenceResolver.Status.VERIFIED) {
                return resolution;
            }
        }
        return null;
    }

    private boolean markStale(ProjectKnowledge knowledge) {
        return markStale(knowledge, ProjectKnowledge.Status.STALE);
    }

    private boolean markStale(ProjectKnowledge knowledge, ProjectKnowledge.Status status) {
        try {
            knowledge.setStatus(status);
            repository.save(knowledge);
            return true;
        } catch (Exception e) {
            log.warn("[ProjectKnowledge] 更新知识状态失败（跳过该条）id={} status={}: {}",
                    knowledge.getId(), status, e.getMessage());
            return false;
        }
    }

    /**
     * API/前端只读列表（全状态，最新在前）。读取失败向上抛：接口故障必须表现为错误，
     * 不能回落成空列表——否则与「确实没有知识」无法区分（整改方案 R3）。
     */
    public List<ProjectKnowledge> list(Long projectId) {
        if (repository == null || projectId == null) {
            return new ArrayList<ProjectKnowledge>();
        }
        List<ProjectKnowledge> all = repository.findByProjectIdOrderByUpdatedAtDesc(projectId);
        return all != null ? all : new ArrayList<ProjectKnowledge>();
    }

    /**
     * 项目当前有效的蒸馏知识，最新在前，至多 limit 条——供下一轮蒸馏对照，让同一件事的再表述就地更新，
     * 而不是另起一条把更早的知识挤出注入窗口。读取失败按没有处理：对照旧知识只是为了不重复入库，
     * 不该让蒸馏因此失败。
     */
    public List<ProjectKnowledge> listActiveDistilled(Long projectId, int limit) {
        List<ProjectKnowledge> distilled = new ArrayList<ProjectKnowledge>();
        if (repository == null || projectId == null || limit <= 0) {
            return distilled;
        }
        try {
            List<ProjectKnowledge> active = repository
                    .findByProjectIdAndStatusOrderByUpdatedAtDesc(projectId, ProjectKnowledge.Status.ACTIVE);
            if (active == null) {
                return distilled;
            }
            // 汇总行由覆盖计算写入、人工维护行由人改：都不交给蒸馏去更新
            for (ProjectKnowledge knowledge : active) {
                if (distilled.size() >= limit) {
                    break;
                }
                if (knowledge != null && knowledge.getId() != null
                        && knowledge.getOrigin() == ProjectKnowledge.Origin.AGENT_DISTILL) {
                    distilled.add(knowledge);
                }
            }
            return distilled;
        } catch (Exception e) {
            log.warn("[ProjectKnowledge] 读取已沉淀知识失败（按没有处理）projectId={}：{}", projectId, e.getMessage());
            return new ArrayList<ProjectKnowledge>();
        }
    }

    /** 超配额淘汰：先逐出 STALE（最旧优先），仍超再逐出最旧 ACTIVE。 */
    private void evictOverflow(Long projectId) {
        long total = repository.countByProjectId(projectId);
        if (total <= MAX_ENTRIES_PER_PROJECT) {
            return;
        }
        List<ProjectKnowledge> all = repository.findByProjectIdOrderByUpdatedAtDesc(projectId);
        // 列表最新在前：从尾部（最旧）开始淘汰，STALE 优先于 ACTIVE
        List<ProjectKnowledge> staleOldestFirst = new ArrayList<ProjectKnowledge>();
        List<ProjectKnowledge> activeOldestFirst = new ArrayList<ProjectKnowledge>();
        for (int i = all.size() - 1; i >= 0; i--) {
            ProjectKnowledge knowledge = all.get(i);
            if (knowledge.getStatus() == ProjectKnowledge.Status.STALE) {
                staleOldestFirst.add(knowledge);
            } else {
                activeOldestFirst.add(knowledge);
            }
        }
        List<ProjectKnowledge> toDelete = new ArrayList<ProjectKnowledge>();
        long excess = total - MAX_ENTRIES_PER_PROJECT;
        for (ProjectKnowledge knowledge : staleOldestFirst) {
            if (excess <= 0) {
                break;
            }
            toDelete.add(knowledge);
            excess--;
        }
        for (ProjectKnowledge knowledge : activeOldestFirst) {
            if (excess <= 0) {
                break;
            }
            toDelete.add(knowledge);
            excess--;
        }
        if (!toDelete.isEmpty()) {
            repository.deleteAll(toDelete);
        }
    }

    private static String kindLabel(ProjectKnowledge.Kind kind) {
        if (kind == null) {
            return "事实";
        }
        switch (kind) {
            case AUTHZ_CONTROL:
                return "鉴权控制";
            case ARCH_FACT:
                return "架构事实";
            case PATTERN_OBSERVATION:
                return "模式观察";
            default:
                return "事实";
        }
    }

    private static String originLabel(ProjectKnowledge.Origin origin) {
        if (origin == null) {
            return "提取";
        }
        switch (origin) {
            case DETERMINISTIC:
                return "确定性提取";
            case AGENT_DISTILL:
                return "批次蒸馏";
            case HUMAN:
                return "人工维护";
            default:
                return "提取";
        }
    }
}
