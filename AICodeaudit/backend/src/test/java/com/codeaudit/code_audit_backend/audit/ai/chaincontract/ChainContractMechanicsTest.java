package com.codeaudit.code_audit_backend.audit.ai.chaincontract;

import com.codeaudit.code_audit_backend.analysis.chain.ChainNormalizer;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChainEdge;
import com.codeaudit.code_audit_backend.analysis.chain.model.ChainEdgeKind;
import com.codeaudit.code_audit_backend.analysis.chain.model.ChainSource;
import com.codeaudit.code_audit_backend.analysis.chain.model.EdgeOrigin;
import com.codeaudit.code_audit_backend.analysis.chain.model.EntryPoint;
import com.codeaudit.code_audit_backend.analysis.chain.model.EntryPointType;
import com.codeaudit.code_audit_backend.analysis.chain.model.MethodRef;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S2/TODO-070 链级输出契约核心机制：解析宽松容错、超集校验（漏链/否决无证据/格式）、
 * 注入段与 repair 提示文案。
 */
class ChainContractMechanicsTest {

    private static AuditChain chain(String file, String method) {
        MethodRef entry = MethodRef.builder().file("src/E.java").method("entry").build();
        MethodRef sink = MethodRef.builder().file(file).method(method).build();
        return AuditChain.builder()
                .chainId(ChainNormalizer.chainId(sink, Arrays.asList(entry, sink)))
                .sink(sink)
                .ruleKey("r").ruleVersion("v")
                .edges(Collections.singletonList(AuditChainEdge.builder()
                        .from(entry).to(sink)
                        .kind(ChainEdgeKind.STATIC_CALL).origin(EdgeOrigin.SAST_SEEDED).build()))
                .entry(EntryPoint.builder().type(EntryPointType.HTTP_ROUTE).ref("/api/x").build())
                .source(ChainSource.SAST)
                .build();
    }

    // ------------------------------------------------------------------
    // 解析器
    // ------------------------------------------------------------------

    private static String hash64(char c) {
        StringBuilder sb = new StringBuilder(64);
        for (int i = 0; i < 64; i++) {
            sb.append(c);
        }
        return sb.toString();
    }

    @Test
    void 解析器_围栏与自由文本中提取chains() {
        String answer = "分析如下：\n```json\n{\"isVulnerable\":\"存在漏洞！\",\"chains\":["
                + "{\"chainId\":\"" + hash64('a') + "\",\"verdict\":\"confirmed\"},"
                + "{\"chainId\":\"" + hash64('b') + "\",\"verdict\":\"refuted\","
                + "\"refuteReason\":\"SANITIZER_ON_ALL_PATHS\","
                + "\"evidenceRefs\":[{\"file\":\"src/B.java\",\"lineStart\":3,\"lineEnd\":3}]}]}\n```";
        ChainContractAnswer parsed = ChainContractAnswerParser.parse(answer);
        assertTrue(parsed.isChainsPresent());
        assertEquals(2, parsed.getChains().size());
        assertEquals("CONFIRMED", parsed.getChains().get(0).getVerdict());
        assertEquals("REFUTED", parsed.getChains().get(1).getVerdict());
        assertEquals(1, parsed.getChains().get(1).getEvidenceRefs().size());
    }

    @Test
    void 解析器_repair轮顶层chains数组形态() {
        // repair 提示词要求输出 chains 数组时，模型常裸输出顶层 [{...}]（无对象包裹）——同样采信
        String answer = "[\n  {\"chainId\": \"" + hash64('a') + "\", \"verdict\": \"confirmed\"}\n]";
        ChainContractAnswer parsed = ChainContractAnswerParser.parse(answer);
        assertTrue(parsed.isChainsPresent());
        assertEquals(1, parsed.getChains().size());
        assertEquals("CONFIRMED", parsed.getChains().get(0).getVerdict());
        // 围栏包裹的顶层数组同样兼容
        ChainContractAnswer fenced = ChainContractAnswerParser.parse(
                "```json\n[{\"chainId\": \"" + hash64('b') + "\", \"verdict\": \"INCONCLUSIVE\"}]\n```");
        assertTrue(fenced.isChainsPresent());
        assertEquals("INCONCLUSIVE", fenced.getChains().get(0).getVerdict());
        // 非对象数组（字符串数组等）不误判
        assertFalse(ChainContractAnswerParser.parse("[\"just text\"]").isChainsPresent());
    }

    @Test
    void 解析器_无chains字段与空输入安全() {
        assertFalse(ChainContractAnswerParser.parse(null).isChainsPresent());
        assertFalse(ChainContractAnswerParser.parse("不是 JSON").isChainsPresent());
        assertFalse(ChainContractAnswerParser.parse("{\"isVulnerable\":\"存在漏洞！\"}").isChainsPresent());
        assertTrue(ChainContractAnswerParser.parse("{\"chains\":[]}").isChainsPresent());
        assertTrue(ChainContractAnswerParser.parse("{\"chains\":[]}").getChains().isEmpty());
    }

    // ------------------------------------------------------------------
    // 超集校验
    // ------------------------------------------------------------------

    @Test
    void 校验_全部处置且合规时通过() {
        AuditChain c1 = chain("src/A.java", "a");
        AuditChain c2 = chain("src/B.java", "b");
        ChainContractAnswer answer = new ChainContractAnswer();
        answer.setChainsPresent(true);
        answer.getChains().add(disposition(c1.getChainId(), "CONFIRMED", null, 0));
        answer.getChains().add(disposition(c2.getChainId(), "REFUTED", "SANITIZER_ON_ALL_PATHS", 1));
        ChainSupersetVerifier.Violations violations =
                ChainSupersetVerifier.verify(Arrays.asList(c1, c2), answer);
        assertTrue(violations.isEmpty(), violations.summary());
    }

    @Test
    void 校验_漏链即违规_被证据否决不算漏() {
        AuditChain c1 = chain("src/A.java", "a");
        AuditChain c2 = chain("src/B.java", "b");
        ChainContractAnswer answer = new ChainContractAnswer();
        answer.getChains().add(disposition(c2.getChainId(), "REFUTED", "UNREACHABLE_ENTRY", 1));
        ChainSupersetVerifier.Violations violations =
                ChainSupersetVerifier.verify(Arrays.asList(c1, c2), answer);
        assertEquals(Collections.singletonList(c1.getChainId()), violations.missingChainIds);
        assertFalse(violations.refutedWithoutEvidence.contains(c2.getChainId()));
    }

    @Test
    void 校验_REFUTED缺原因或缺证据违规() {
        AuditChain c1 = chain("src/A.java", "a");
        ChainContractAnswer noReason = new ChainContractAnswer();
        noReason.getChains().add(disposition(c1.getChainId(), "REFUTED", null, 1));
        assertEquals(Collections.singletonList(c1.getChainId()),
                ChainSupersetVerifier.verify(Collections.singletonList(c1), noReason).refutedWithoutEvidence);

        ChainContractAnswer noEvidence = new ChainContractAnswer();
        noEvidence.getChains().add(disposition(c1.getChainId(), "REFUTED", "TAINT_LOSS", 0));
        assertEquals(Collections.singletonList(c1.getChainId()),
                ChainSupersetVerifier.verify(Collections.singletonList(c1), noEvidence).refutedWithoutEvidence);
    }

    @Test
    void 校验_格式非法与未知verdict违规_输出为空全漏() {
        AuditChain c1 = chain("src/A.java", "a");
        ChainContractAnswer answer = new ChainContractAnswer();
        answer.getChains().add(disposition("not-a-hash", "CONFIRMED", null, 0));
        ChainSupersetVerifier.Violations violations =
                ChainSupersetVerifier.verify(Collections.singletonList(c1), answer);
        assertEquals(Collections.singletonList("not-a-hash"), violations.malformedChainIds);
        assertEquals(Collections.singletonList(c1.getChainId()), violations.missingChainIds);

        ChainSupersetVerifier.Violations empty =
                ChainSupersetVerifier.verify(Collections.singletonList(c1), new ChainContractAnswer());
        assertEquals(Collections.singletonList(c1.getChainId()), empty.missingChainIds);
        assertEquals("missing=1", empty.summary());
    }

    @Test
    void 截断同源_41条链_注入40校验40无违规() {
        // TODO-153/PR-C（修复 D4）：注入集与校验期望集同一份 cap 后列表
        List<AuditChain> all = new ArrayList<AuditChain>();
        for (int i = 0; i < 41; i++) {
            all.add(chain("src/F" + i + ".java", "m" + i));
        }
        List<AuditChain> capped = ChainContractBudget.cap(all, 40);
        assertEquals(40, capped.size());
        assertEquals(1, ChainContractBudget.droppedCount(all, 40));
        assertEquals(1, ChainContractBudget.droppedChainIds(all, 40, 5).size());

        // 注入段：cap 后列表进入 buildInjectionSection，count=40 且不再内部截断
        String section = ChainContractPrompts.buildInjectionSection(capped, 40);
        assertTrue(section.contains("<known_chains count=\"40\">"));
        assertFalse(section.contains("truncated"));

        // 校验：对 cap 内 40 条全部处置 → 无 missing 违规
        ChainContractAnswer answer = new ChainContractAnswer();
        answer.setChainsPresent(true);
        for (AuditChain c : capped) {
            answer.getChains().add(disposition(c.getChainId(), "CONFIRMED", null, 0));
        }
        assertTrue(ChainSupersetVerifier.verify(capped, answer).isEmpty(),
                "同源 cap 下校验通过——被 cap 掉的链不要求处置");

        // 反证（D4 场景）：校验若用全量 41 条则必违例
        assertFalse(ChainSupersetVerifier.verify(all, answer).isEmpty(),
                "全量期望 + cap 内处置 = 机制性违例（PR-C 要消灭的场景）");
    }

    // ------------------------------------------------------------------
    // 注入与 repair 文案
    // ------------------------------------------------------------------

    @Test
    void 注入段_包含义务文案与链清单() {
        List<AuditChain> chains = Arrays.asList(chain("src/A.java", "a"), chain("src/B.java", "b"));
        String section = ChainContractPrompts.buildInjectionSection(chains, 40);
        assertTrue(section.contains("调用链处置义务"));
        assertTrue(section.contains("chainId"));
        assertTrue(section.contains("src/e.java#entry->src/a.java#a"));
        assertTrue(section.contains("<known_chains count=\"2\">"));
        assertFalse(section.contains("truncated"));
        // chainId 必须以完整 64 位形态注入（模型原样回填的前提，verifier 按 64hex 校验）
        for (AuditChain c : chains) {
            assertTrue(section.contains(c.getChainId()));
        }
    }

    @Test
    void 注入段_超限截断标注与空输入() {
        assertEquals("", ChainContractPrompts.buildInjectionSection(null, 40));
        assertEquals("", ChainContractPrompts.buildInjectionSection(
                Collections.<AuditChain>emptyList(), 40));
        String section = ChainContractPrompts.buildInjectionSection(
                Arrays.asList(chain("src/A.java", "a"), chain("src/B.java", "b")), 1);
        assertTrue(section.contains("truncated=\"true\" total=\"2\""));
        assertTrue(section.contains("已截断至 1"));
    }

    @Test
    void repair提示_点名违规明细() {
        ChainSupersetVerifier.Violations violations = new ChainSupersetVerifier.Violations();
        violations.missingChainIds.add("abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890");
        String prompt = ChainContractPrompts.buildRepairPrompt(violations);
        // chainId 以完整 64 位形态点名（截断形态模型无法回填，会持续 malformed）
        assertTrue(prompt.contains("abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890"));
        assertFalse(prompt.contains("abcdef123456…"));
        assertTrue(prompt.contains("遗漏未处置的链"));
    }

    private static ChainContractAnswer.ChainDisposition disposition(String chainId, String verdict,
                                                                    String refuteReason, int evidenceCount) {
        ChainContractAnswer.ChainDisposition d = new ChainContractAnswer.ChainDisposition();
        d.setChainId(chainId);
        d.setVerdict(verdict);
        d.setRefuteReason(refuteReason);
        for (int i = 0; i < evidenceCount; i++) {
            ChainContractAnswer.EvidenceLine line = new ChainContractAnswer.EvidenceLine();
            line.setFile("src/E.java");
            line.setLineStart(1 + i);
            d.getEvidenceRefs().add(line);
        }
        return d;
    }
}
