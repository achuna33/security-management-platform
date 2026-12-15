package com.codeaudit.code_audit_backend.audit.knowledge;

import com.alibaba.fastjson2.JSON;
import com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeEvidenceResolver.FactEvidence;
import com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeEvidenceResolver.Resolution;
import com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeEvidenceResolver.Status;
import com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeDistillAnswer.DistillFact;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import static com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeReplaySupport.FILE_UUIDS;
import static com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeReplaySupport.artifactDir;
import static com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeReplaySupport.resource;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 真实代码包回放（方案 §9.1：「夹具 235 与 72-R 的 60 条证据全部 VERIFIED」）。
 *
 * <p>夹具里的证据指向真实项目的代码包，代码包不进仓库；解析顺序本身由 {@link KnowledgeEvidenceResolverTest}
 * 用构造归档逐条覆盖。本类只在命令行指定了代码包目录时运行：</p>
 *
 * <pre>
 *   -Dknowledge.replay.p72=&lt;目录&gt;   （项目 72 的代码包：源码 + 内嵌 jar，约 290MB）
 *   -Dknowledge.replay.p235=&lt;目录&gt;  （项目 235 的代码包）
 * </pre>
 *
 * <p>{@code file_uuid} 取自库中 {@code project_configs.file_uuid}，与线上取数一致（235 的不带扩展名，
 * 走归档会话的前缀匹配）。目录里只放该项目的那一个代码包原件。</p>
 */
class KnowledgeRealArtifactReplayTest {

    @Test
    void p72RevisedRulesFixtureResolvesInsideTheNestedJar() throws IOException {
        String dir = artifactDir(72L);
        Assumptions.assumeTrue(dir != null, "未指定项目 72 的代码包目录");
        Replay replay = replay(dir, FILE_UUIDS.get(72L),
                "/knowledge-distill/distill-answer-p72-two-track-revised-rules.json");
        // 夹具 72-R：10 条事实、32 条证据，全部位于内嵌的 jimureport starter jar
        assertEquals(10, replay.facts);
        assertEquals(32, replay.evidences);
    }

    @Test
    void p235TwoTrackFixtureResolvesInTopLevelEntries() throws IOException {
        String dir = artifactDir(235L);
        Assumptions.assumeTrue(dir != null, "未指定项目 235 的代码包目录");
        Replay replay = replay(dir, FILE_UUIDS.get(235L), "/knowledge-distill/distill-answer-p235-two-track.json");
        // 夹具 235：10 条事实、28 条证据，全部在顶层条目里
        assertEquals(10, replay.facts);
        assertEquals(28, replay.evidences);
    }

    private static final class Replay {
        int facts;
        int evidences;
        final List<String> lines = new ArrayList<String>();
        final List<String> notVerified = new ArrayList<String>();
    }

    private static Replay replay(String dir, String fileUuid, String fixture) throws IOException {
        assertTrue(new File(dir).isDirectory(), "代码包目录不存在：" + dir);
        // 夹具是包装结构：元信息 + answer（模型原始回答，未改动）
        KnowledgeDistillAnswer answer = KnowledgeDistillAnswerParser.parse(
                JSON.parseObject(resource(fixture)).getString("answer"));
        assertTrue(answer.isJsonPresent(), "夹具不是可解析的 JSON：" + fixture);
        List<DistillFact> facts = answer.getFacts();
        Replay replay = new Replay();
        replay.facts = facts.size();
        long startedAt = System.currentTimeMillis();
        try (KnowledgeEvidenceResolver resolver = KnowledgeEvidenceResolver.open(dir, fileUuid)) {
            assertTrue(resolver.isAvailable(), "代码包打不开：" + dir + " / " + fileUuid);
            List<FactEvidence> resolved = resolver.resolveAll(facts);
            long elapsed = System.currentTimeMillis() - startedAt;
            for (int i = 0; i < facts.size(); i++) {
                for (Resolution resolution : resolved.get(i).getEvidences()) {
                    replay.evidences++;
                    String line = resolution.getStatus() + "  " + resolution.getRef() + "  ->  " + resolution.getSourceFile();
                    replay.lines.add("  #" + (i + 1) + " " + line);
                    if (resolution.getStatus() != Status.VERIFIED) {
                        replay.notVerified.add(line + "  (" + resolution.getDetail() + ")");
                    }
                }
            }
            System.out.println("[real-artifact-replay] " + fixture + " facts=" + facts.size()
                    + " evidences=" + replay.evidences + " notVerified=" + replay.notVerified.size()
                    + " resolveMs=" + elapsed);
            for (String line : replay.lines) {
                System.out.println(line);
            }
        }
        StringBuilder message = new StringBuilder();
        for (String line : replay.notVerified) {
            message.append("\n").append(line);
        }
        assertTrue(replay.notVerified.isEmpty(), "有证据在真实代码包里定位不到：" + message);
        return replay;
    }
}
