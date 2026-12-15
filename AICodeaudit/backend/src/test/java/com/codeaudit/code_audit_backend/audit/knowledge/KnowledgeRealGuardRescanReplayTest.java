package com.codeaudit.code_audit_backend.audit.knowledge;

import com.codeaudit.code_audit_backend.model.ProjectKnowledge;
import com.codeaudit.code_audit_backend.repository.ProjectKnowledgeRepository;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeReplaySupport.FILE_UUIDS;
import static com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeReplaySupport.artifactDir;
import static com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeReplaySupport.pathOf;
import static com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeReplaySupport.readJsonLines;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 存量回扫预演：部署后首次启动，{@link KnowledgeGuardRescanService} 会自动对全部 ACTIVE 行回扫新守门规则，
 * 命中者置 STALE（不删除）。这里用只读导出的 {@code project_knowledge} 全表预演「会命中哪些」；
 * 对提供了代码包的项目，再预演「存量证据在当前代码包里还能不能定位」——制品变化后的失效检查按此判定
 * （至少一条证据可定位 → 保留并补指纹锚；否则置 STALE）。
 *
 * <p>只在命令行指定了导出文件时运行（导出格式见 {@link KnowledgeReplaySupport}）：</p>
 *
 * <pre>
 *   -Dknowledge.replay.knowledgeFile=&lt;knowledge.jsonl&gt;
 *   -Dknowledge.replay.p&lt;projectId&gt;=&lt;代码包目录&gt;   可选：有的项目才做证据定位预演
 * </pre>
 */
class KnowledgeRealGuardRescanReplayTest {

    private static final String KNOWLEDGE_FILE = "knowledge.replay.knowledgeFile";

    @Test
    void showsWhichExistingRowsTheStartupRescanWouldRetire() throws IOException {
        List<ProjectKnowledge> rows = knowledgeRows();
        List<ProjectKnowledge> active = new ArrayList<ProjectKnowledge>();
        for (ProjectKnowledge row : rows) {
            if (row.getStatus() == ProjectKnowledge.Status.ACTIVE) {
                active.add(row);
            }
        }

        ProjectKnowledgeRepository repository = mock(ProjectKnowledgeRepository.class);
        List<ProjectKnowledge> saved = new ArrayList<ProjectKnowledge>();
        when(repository.save(any(ProjectKnowledge.class))).thenAnswer(invocation -> {
            saved.add(invocation.getArgument(0));
            return invocation.getArgument(0);
        });
        when(repository.findByStatusOrderByIdAsc(ProjectKnowledge.Status.ACTIVE)).thenReturn(active);

        int retired = new ProjectKnowledgeService(repository).markStaleByGuard(active);

        // 回扫与启动钩子走同一个入口；命中与否只取决于守门判定
        int rejected = 0;
        System.out.println("[real-guard-rescan] rows=" + rows.size() + " active=" + active.size()
                + " wouldGoStale=" + retired);
        for (ProjectKnowledge row : active) {
            KnowledgeContentGuard.Verdict verdict = KnowledgeContentGuard.evaluate(row.getTitle(), row.getContent());
            assertEquals(row.getStatus() == ProjectKnowledge.Status.STALE, verdict.isRejected(),
                    "状态与守门判定不一致 id=" + row.getId());
            if (verdict.isRejected()) {
                rejected++;
                System.out.println("      STALE  id=" + row.getId() + " project=" + row.getProjectId()
                        + "  " + row.getTitle() + "  ｜" + verdict.summary());
            }
        }
        assertEquals(rejected, retired);
        assertEquals(rejected, saved.size());
    }

    @Test
    void showsWhetherExistingEvidenceIsStillLocatable() throws IOException {
        Map<Long, String> artifacts = new HashMap<Long, String>();
        for (Long projectId : FILE_UUIDS.keySet()) {
            String dir = artifactDir(projectId);
            if (dir != null) {
                artifacts.put(projectId, dir);
            }
        }
        Assumptions.assumeTrue(!artifacts.isEmpty(), "未指定任何代码包目录");
        List<ProjectKnowledge> rows = knowledgeRows();

        for (Map.Entry<Long, String> artifact : artifacts.entrySet()) {
            int total = 0;
            int locatable = 0;
            try (KnowledgeEvidenceResolver resolver = KnowledgeEvidenceResolver.open(
                    artifact.getValue(), FILE_UUIDS.get(artifact.getKey()))) {
                assertTrue(resolver.isAvailable(), "代码包打不开：" + artifact.getValue());
                for (ProjectKnowledge row : rows) {
                    if (!artifact.getKey().equals(row.getProjectId())) {
                        continue;
                    }
                    total++;
                    List<KnowledgeEvidenceResolver.Resolution> resolutions =
                            resolver.resolveEvidenceRefsJson(row.getEvidenceRefs());
                    int verified = 0;
                    for (KnowledgeEvidenceResolver.Resolution resolution : resolutions) {
                        if (resolution.getStatus() == KnowledgeEvidenceResolver.Status.VERIFIED) {
                            verified++;
                        }
                    }
                    boolean survives = verified > 0;
                    if (survives) {
                        locatable++;
                    }
                    System.out.println("      " + (survives ? "保留" : "STALE") + "  id=" + row.getId()
                            + "  证据 " + verified + " / " + resolutions.size() + " 可定位"
                            + "  指纹=" + (row.getFileHash() == null ? "无" : "有")
                            + "  " + row.getTitle());
                }
            }
            System.out.println("[real-evidence-locatability] projectId=" + artifact.getKey() + " rows=" + total
                    + " locatable=" + locatable + " unlocatable=" + (total - locatable));
        }
    }

    private static List<ProjectKnowledge> knowledgeRows() throws IOException {
        String file = pathOf(KNOWLEDGE_FILE);
        Assumptions.assumeTrue(file != null, "未指定存量知识导出文件（-" + KNOWLEDGE_FILE + "）");
        List<ProjectKnowledge> rows = readJsonLines(new File(file), ProjectKnowledge.class);
        assertFalse(rows.isEmpty(), "导出文件里没有知识行");
        return rows;
    }
}
