package com.codeaudit.code_audit_backend.finding;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 「下一步」判定与前端共用的测试向量（contracts/finding-registry-v1/fixtures/next-step.vectors.json）：
 * 逐条读取、逐条断言，前端 nextStep.vectors.test.ts 读的是同一份文件——改规则时两端一起红。
 * 向量文件只读，本测试不修改它。
 */
class NextStepResolverVectorsTest {

    private static final String RELATIVE = "contracts/finding-registry-v1/fixtures/next-step.vectors.json";

    /** 2026-11-30 落地时的向量条数：之后只增不减，少于它说明文件被截断。 */
    private static final int MIN_VECTORS = 33;

    @Test
    void everySharedVectorResolvesIdenticallyToTheFrontend() throws IOException {
        JsonNode root = new ObjectMapper().readTree(Files.readAllBytes(vectorFile()));
        JsonNode vectors = root.path("vectors");
        assertTrue(vectors.isArray(), "vectors 必须是数组");
        assertTrue(vectors.size() >= MIN_VECTORS,
                "共享向量条数不应少于 " + MIN_VECTORS + "，实际 " + vectors.size());

        List<String> failures = new ArrayList<String>();
        int index = 0;
        for (JsonNode vector : vectors) {
            String label = "#" + index + " " + vector.path("name").asText("");
            index++;
            NextStepResolver.Input input = toInput(vector.path("input"));
            NextStepResolver.Result actual = NextStepResolver.resolve(input);
            JsonNode expect = vector.path("expect");
            assertField(failures, label, "step", expect.path("step").asText(), actual.getStep());
            assertField(failures, label, "engine", expect.path("engine").asText(), actual.getEngine());
            assertField(failures, label, "ai", expect.path("ai").asText(), actual.getAi());
            assertField(failures, label, "reasonBucket", expect.path("reasonBucket").asText(), actual.getReasonBucket());
            assertField(failures, label, "divergent", expect.path("divergent").asBoolean(), actual.isDivergent());
            assertField(failures, label, "unverifiedFix", expect.path("unverifiedFix").asBoolean(),
                    actual.isUnverifiedFix());
            // 与前端向量测试同口径：note 只在向量给出时才比对
            if (expect.hasNonNull("note")) {
                assertField(failures, label, "note", expect.path("note").asText(), actual.getNote());
            }
        }
        assertEquals(index, vectors.size());
        assertTrue(failures.isEmpty(), "「下一步」判定与共享向量不一致（共 " + failures.size() + " 条）：\n"
                + String.join("\n", failures));
    }

    @Test
    void resolverCoversEveryStepOfTheSharedVocabulary() {
        java.util.Set<String> steps = new java.util.HashSet<String>();
        steps.add(NextStepResolver.resolve(input().status("open").aiAuditConclusion("存在漏洞！").proofStatus("PROVEN")).getStep());
        steps.add(NextStepResolver.resolve(input().status("open").aiAuditConclusion("不是漏洞！").proofStatus("SANITIZED")).getStep());
        steps.add(NextStepResolver.resolve(input().status("open").aiAuditConclusion("不是漏洞！").proofStatus("PROVEN")).getStep());
        steps.add(NextStepResolver.resolve(input().status("open").aiAuditConclusion("需要人工复核")).getStep());
        steps.add(NextStepResolver.resolve(input().status("open").proofStatus("PROVEN")).getStep());
        steps.add(NextStepResolver.resolve(input().status("fixed_candidate")).getStep());
        // 已确认：通报在前（未通报 → 待通报），其次待复测，最后通报后待跟进；已结案单列
        steps.add(NextStepResolver.resolve(input().status("confirmed").notifyApplicable(true)).getStep());
        steps.add(NextStepResolver.resolve(input().status("confirmed").retestPending(true)).getStep());
        steps.add(NextStepResolver.resolve(input().status("confirmed")).getStep());
        steps.add(NextStepResolver.resolve(input().status("false_positive")).getStep());
        assertEquals(new java.util.TreeSet<String>(java.util.Arrays.asList(
                NextStepResolver.STEP_PRIORITY_CONFIRM, NextStepResolver.STEP_SUSPECTED_FP,
                NextStepResolver.STEP_DIVERGENT, NextStepResolver.STEP_NEEDS_HUMAN,
                NextStepResolver.STEP_PENDING_AI, NextStepResolver.STEP_PENDING_REVERIFY,
                NextStepResolver.STEP_PENDING_NOTIFY, NextStepResolver.STEP_PENDING_RETEST,
                NextStepResolver.STEP_FOLLOW_UP, NextStepResolver.STEP_DISPOSED)), steps);
        assertNotNull(NextStepResolver.ALL_STEPS);
    }

    private static void assertField(List<String> failures, String label, String field, Object expected, Object actual) {
        if (!expected.equals(actual)) {
            failures.add(label + " · " + field + " 期望=" + expected + " 实际=" + actual);
        }
    }

    private static NextStepResolver.Input toInput(JsonNode node) {
        NextStepResolver.Input input = input();
        input.status(text(node, "status"));
        input.resolutionType(text(node, "resolutionType"));
        input.aiAuditConclusion(text(node, "aiAuditConclusion"));
        input.reviewReasonCode(text(node, "reviewReasonCode"));
        input.proofStatus(text(node, "proofStatus"));
        JsonNode hit = node.get("hit");
        if (hit != null && !hit.isNull()) {
            input.hit(hit.isBoolean() ? (Object) hit.asBoolean() : hit.isNumber() ? (Object) hit.asInt() : hit.asText());
        }
        JsonNode requires = node.get("requiresLlmScreening");
        input.requiresLlmScreening(requires != null && requires.asBoolean(false));
        JsonNode enabled = node.get("aiAuditEnabled");
        // 向量文件约定：aiAuditEnabled 缺省按 true；前端向量测试显式传 { aiAuditEnabled: true, ...vector.input }
        input.aiAuditEnabled(enabled == null || enabled.isNull() ? Boolean.TRUE : enabled.asBoolean());
        // 向量文件约定：通报与复测两项缺省按 false / null（不能通报、没有待复测、没有通报记录）
        input.vulnOpsSyncStatus(text(node, "vulnOpsSyncStatus"));
        JsonNode applicable = node.get("notifyApplicable");
        input.notifyApplicable(applicable == null || applicable.isNull() ? null : Boolean.valueOf(applicable.asBoolean()));
        JsonNode retestPending = node.get("retestPending");
        input.retestPending(retestPending != null && retestPending.asBoolean(false));
        return input;
    }

    private static String text(JsonNode node, String field) {
        JsonNode value = node.get(field);
        return value != null && value.isTextual() ? value.asText() : null;
    }

    private static NextStepResolver.Input input() {
        return new NextStepResolver.Input();
    }

    /** surefire 工作目录是模块目录（backend-scan-orch/），逐级向上找到仓库根下的 contracts。 */
    private static Path vectorFile() {
        Path dir = Paths.get(System.getProperty("user.dir")).toAbsolutePath();
        for (int i = 0; i < 5 && dir != null; i++) {
            Path candidate = dir.resolve(RELATIVE);
            if (Files.isRegularFile(candidate)) {
                return candidate;
            }
            dir = dir.getParent();
        }
        throw new IllegalStateException("找不到共享测试向量 " + RELATIVE
                + "（从 " + System.getProperty("user.dir") + " 向上查找）；向量文件是前后端「下一步」规则的事实源，不允许缺失");
    }
}
