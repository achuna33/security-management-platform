package com.codeaudit.code_audit_backend.audit.knowledge;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 守门模式表对 4 份线上回答夹具的回归：共 40 条事实，应拒收 9 条，其余通过。
 * 夹具直接取自复现与前置验证的回答，见 docs/项目知识自动沉淀整改方案-2026-12-13.md §4.3。
 */
class KnowledgeDistillGuardFixtureTest {

    static final String STRICT = "distill-answer-p72-rich-corpus-strict-rule.json";
    static final String RELAXED = "distill-answer-p72-rich-corpus-relaxed-rule.json";
    static final String P235 = "distill-answer-p235-two-track.json";
    static final String P72_REVISED = "distill-answer-p72-two-track-revised-rules.json";

    static KnowledgeDistillAnswer load(String file) throws IOException {
        JSONObject fixture = JSON.parseObject(readResource("/knowledge-distill/" + file));
        return KnowledgeDistillAnswerParser.parse(fixture.getString("answer"));
    }

    @Test
    void richCorpusStrictRuleFixture() throws IOException {
        // B-6「均不含路径穿越校验逻辑」、B-7「方法 c 未标注 @RequiresRoles…」、B-9「制品内无解压逻辑」
        expectRejects(STRICT, 6, 7, 9);
    }

    @Test
    void richCorpusRelaxedRuleFixture() throws IOException {
        // D-6（按 D6 的建议：带有效性判断的机制描述不入库）、D-7、D-8、D-10
        expectRejects(RELAXED, 6, 7, 8, 10);
    }

    @Test
    void p235TwoTrackFixture() throws IOException {
        // 第 8 条「鉴权实现位于 MVC 拦截器层，无 Spring Security 过滤器链」
        expectRejects(P235, 8);
    }

    @Test
    void p72TwoTrackRevisedRulesFixture() throws IOException {
        // 第 9 条「项目制品内无解压逻辑」
        expectRejects(P72_REVISED, 9);
    }

    @Test
    void mechanismFallbackFactsMustSurvive() throws IOException {
        // 235 第 4、5 条讲的是「无注解时走兜底」的机制，是信息量最大的两条，不能被入口级规则误杀
        KnowledgeDistillAnswer answer = load(P235);
        for (int index : new int[]{4, 5}) {
            KnowledgeDistillAnswer.DistillFact fact = answer.getFacts().get(index - 1);
            assertTrue(fact.getContent().contains("无注解") || fact.getContent().contains("均无 @RoleGate"),
                    "夹具第 " + index + " 条应含无注解兜底的机制描述");
            assertFalse(KnowledgeContentGuard.evaluate(fact.getTitle(), fact.getContent()).isRejected(),
                    "235 第 " + index + " 条必须通过：" + fact.getContent());
        }
        // 72-R 第 7 条是对单个入口的校验描述（写有哪些校验，不是缺什么），按结构事实保留
        KnowledgeDistillAnswer.DistillFact download = load(P72_REVISED).getFacts().get(6);
        assertTrue(download.getContent().contains("校验"));
        assertFalse(KnowledgeContentGuard.evaluate(download.getTitle(), download.getContent()).isRejected());
    }

    @Test
    void fortyFactsNineRejectsInTotal() throws IOException {
        int total = 0;
        int rejected = 0;
        for (String file : new String[]{STRICT, RELAXED, P235, P72_REVISED}) {
            for (KnowledgeDistillAnswer.DistillFact fact : load(file).getFacts()) {
                total++;
                if (KnowledgeContentGuard.evaluate(fact.getTitle(), fact.getContent()).isRejected()) {
                    rejected++;
                }
            }
        }
        assertEquals(40, total);
        assertEquals(9, rejected);
    }

    static void expectRejects(String file, int... rejectedIndexes) throws IOException {
        Set<Integer> expected = new LinkedHashSet<Integer>();
        for (int index : rejectedIndexes) {
            expected.add(index);
        }
        KnowledgeDistillAnswer answer = load(file);
        assertTrue(answer.isJsonPresent(), file + "：夹具回答应能解析出 JSON 对象");
        int rejected = 0;
        for (int i = 0; i < answer.getFacts().size(); i++) {
            KnowledgeDistillAnswer.DistillFact fact = answer.getFacts().get(i);
            KnowledgeContentGuard.Verdict verdict = KnowledgeContentGuard.evaluate(fact.getTitle(), fact.getContent());
            boolean shouldReject = expected.contains(i + 1);
            assertEquals(shouldReject, verdict.isRejected(), file + " 第 " + (i + 1) + " 条"
                    + (shouldReject ? "应拒收，实际通过：" : "应通过，实际拒收：" + verdict.summary() + " | ")
                    + fact.getContent());
            if (verdict.isRejected()) {
                rejected++;
            }
        }
        assertEquals(expected.size(), rejected, file + "：拒收条数");
    }

    private static String readResource(String name) throws IOException {
        try (InputStream in = KnowledgeDistillGuardFixtureTest.class.getResourceAsStream(name)) {
            assertTrue(in != null, "缺少测试资源 " + name);
            ByteArrayOutputStream buffer = new ByteArrayOutputStream();
            byte[] chunk = new byte[8192];
            int read;
            while ((read = in.read(chunk)) != -1) {
                buffer.write(chunk, 0, read);
            }
            return new String(buffer.toByteArray(), StandardCharsets.UTF_8);
        }
    }
}
