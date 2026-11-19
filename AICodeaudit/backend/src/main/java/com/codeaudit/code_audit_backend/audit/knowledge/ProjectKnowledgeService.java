package com.codeaudit.code_audit_backend.audit.knowledge;

import com.codeaudit.code_audit_backend.model.ProjectKnowledge;
import com.codeaudit.code_audit_backend.repository.ProjectKnowledgeRepository;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.List;
import java.util.function.Function;

/**
 * 项目知识库服务（工作流 C/D 的事实层）。
 *
 * <p>职责：①渲染确定性注入段 {@link #activeFactsSegment}（后续缺陷审计 prompt 的
 * 头部背景位——「理解一次、处处复用」，替代每缺陷重新全仓检索）；②守门写入
 * {@link #record}（评价性用语拒收、AGENT_DISTILL 必带证据、同键就地覆盖、每项目
 * 有界）；③指纹失效 {@link #markStaleIfSourceChanged}（新扫描后 sourceFile 指纹
 * 不符的知识置 STALE，不再注入）。</p>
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

    private final ProjectKnowledgeRepository repository;

    public ProjectKnowledgeService(
            @Autowired(required = false) ProjectKnowledgeRepository repository) {
        this.repository = repository;
    }

    /**
     * 渲染 ACTIVE 知识注入段；无知识/未装配/异常返回 null（调用方按「不注入」处理）。
     */
    public String activeFactsSegment(Long projectId) {
        if (repository == null || projectId == null) {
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
     * 守门写入：评价性用语拒收；AGENT_DISTILL 必带有效证据引用；同 (projectId, kind, title)
     * 就地覆盖（更新内容与状态回 ACTIVE）；超出项目配额先淘汰 STALE 再淘汰最旧。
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
            if (KnowledgeContentGuard.containsEvaluativeLanguage(title)
                    || KnowledgeContentGuard.containsEvaluativeLanguage(content)) {
                log.info("[ProjectKnowledge] 拒收（评价性用语）projectId={} kind={} title={}",
                        entry.getProjectId(), entry.getKind(), title);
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
     * 指纹失效：对 ACTIVE 且有 sourceFile 的条目，用 currentHashResolver 取当前内容指纹，
     * 返回 null（文件缺失）或与 fileHash 不符即置 STALE。返回置 STALE 条数。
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

    /** API/前端只读列表（全状态，最新在前）。 */
    public List<ProjectKnowledge> list(Long projectId) {
        if (repository == null || projectId == null) {
            return new ArrayList<ProjectKnowledge>();
        }
        try {
            List<ProjectKnowledge> all = repository.findByProjectIdOrderByUpdatedAtDesc(projectId);
            return all != null ? all : new ArrayList<ProjectKnowledge>();
        } catch (Exception e) {
            log.warn("[ProjectKnowledge] 列表读取失败 projectId={}: {}", projectId, e.getMessage());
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
        // 列表最新在前：从尾部（最旧）开始淘汰，STALE 优先
        List<ProjectKnowledge> toDelete = new ArrayList<ProjectKnowledge>();
        long excess = total - MAX_ENTRIES_PER_PROJECT;
        for (int i = all.size() - 1; i >= 0 && excess > 0; i--) {
            toDelete.add(all.get(i));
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
