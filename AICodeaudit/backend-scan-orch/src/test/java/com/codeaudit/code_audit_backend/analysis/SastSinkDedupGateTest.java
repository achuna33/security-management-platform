package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.audit.SastScanProperties;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Random;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 同任务重复链路无损折叠闸门（TODO-249）。用例对应方案 §4「漏报零增量」逐情形表：
 * 只有在同 sink、同链（或自身无链信息）、且判定不高于保留行时才折叠。
 */
class SastSinkDedupGateTest {

    private static final String SINK = "SSRF|com.x.Svc|50";
    private static final String CHAIN = "com.x.Web.handle->com.x.Svc.call";

    /** 测试用条目：id 只用于断言，candidate 是通道抽取出的轻量候选。 */
    private static final class Item {
        private final String id;
        private final SastSinkDedupGate.Candidate candidate;

        Item(String id, SastSinkDedupGate.Candidate candidate) {
            this.id = id;
            this.candidate = candidate;
        }
    }

    private static SastSinkDedupGate.Candidate chain(String type, String sinkKey, String chainKey, String ruleCode,
                                                     FindingVerdict verdict, Double confidence, String severity) {
        return SastSinkDedupGate.Candidate.of(type, sinkKey, chainKey, ruleCode, verdict, confidence, severity);
    }

    private static SastSinkDedupGate.Candidate bare(String type, String sinkKey, String ruleCode,
                                                    FindingVerdict verdict, Double confidence, String severity) {
        return chain(type, sinkKey, null, ruleCode, verdict, confidence, severity);
    }

    private static SastSinkDedupGate.ChannelPlan<Item> plan(SastSinkDedupGate.Mode mode,
                                                            SastSinkDedupGate.RetainedIndex upstream,
                                                            Item... items) {
        return SastSinkDedupGate.fixed(mode).plan("TEST", Arrays.asList(items),
                item -> item.candidate, upstream);
    }

    private static Set<String> retainedIds(SastSinkDedupGate.ChannelPlan<Item> plan, List<Item> items) {
        Set<String> retained = new HashSet<String>();
        for (Item item : items) {
            if (!plan.decision(item).isFold()) {
                retained.add(item.id);
            }
        }
        return retained;
    }

    // ------------------------------------------------------------ 同链

    @Test
    void sameChainKeepsStrongestAndFoldsTheOther() {
        Item strong = new Item("high", chain("SSRF", SINK, CHAIN, "DEFAULT-12", FindingVerdict.PROVEN, 0.95, "HIGH"));
        Item weak = new Item("medium", chain("SSRF", SINK, CHAIN, "DEFAULT-11", FindingVerdict.PROVEN, 0.95, "MEDIUM"));

        SastSinkDedupGate.ChannelPlan<Item> plan = plan(SastSinkDedupGate.Mode.ON, null, strong, weak);

        assertEquals(Collections.singleton("high"), retainedIds(plan, Arrays.asList(strong, weak)));
        assertEquals(SastSinkDedupGate.Reason.FOLD_SAME_CHAIN, plan.decision(weak).getReason());
        assertEquals("DEFAULT-12", plan.decision(weak).getTargetRuleCode());
        assertTrue(plan.fold(weak));
        assertFalse(plan.fold(strong));
    }

    @Test
    void selectionDoesNotDependOnInputOrder() {
        Item a = new Item("a", chain("SSRF", SINK, CHAIN, "DEFAULT-7", FindingVerdict.PROVEN, 0.95, "HIGH"));
        Item b = new Item("b", chain("SSRF", SINK, CHAIN, "DEFAULT-3", FindingVerdict.PROVEN, 0.95, "HIGH"));
        Item c = new Item("c", chain("SSRF", SINK, CHAIN, "DEFAULT-9", FindingVerdict.CANDIDATE, 0.6, "CRITICAL"));

        Set<String> forward = retainedIds(plan(SastSinkDedupGate.Mode.ON, null, a, b, c), Arrays.asList(a, b, c));
        Set<String> backward = retainedIds(plan(SastSinkDedupGate.Mode.ON, null, c, b, a), Arrays.asList(c, b, a));

        // 判定与置信度相同 → 严重度相同 → ruleId 小的保留，与输入顺序无关
        assertEquals(Collections.singleton("b"), forward);
        assertEquals(forward, backward);
    }

    @Test
    void verdictBeatsSeverityAndFoldedSeverityBecomesFloor() {
        Item provenLow = new Item("proven", chain("SSRF", SINK, CHAIN, "DEFAULT-1", FindingVerdict.PROVEN, 0.95, "LOW"));
        Item candidateCritical = new Item("candidate",
                chain("SSRF", SINK, CHAIN, "DEFAULT-2", FindingVerdict.CANDIDATE, 0.45, "CRITICAL"));

        SastSinkDedupGate.ChannelPlan<Item> plan = plan(SastSinkDedupGate.Mode.ON, null, provenLow, candidateCritical);

        assertEquals(Collections.singleton("proven"), retainedIds(plan, Arrays.asList(provenLow, candidateCritical)));
        assertEquals("CRITICAL", plan.severityFloor(provenLow), "保留行严重度抬到等价类最高，不降级");
        assertNull(plan.severityFloor(candidateCritical));
    }

    @Test
    void differentChainsOfSameSinkAreBothRetained() {
        Item pathOne = new Item("p1", chain("SSRF", SINK, "a->b", "DEFAULT-1", FindingVerdict.PROVEN, 0.95, "HIGH"));
        Item pathTwo = new Item("p2", chain("SSRF", SINK, "c->d->b", "DEFAULT-1", FindingVerdict.CANDIDATE, 0.45, "HIGH"));

        Set<String> retained = retainedIds(plan(SastSinkDedupGate.Mode.ON, null, pathOne, pathTwo),
                Arrays.asList(pathOne, pathTwo));

        assertEquals(new HashSet<String>(Arrays.asList("p1", "p2")), retained, "多路径一条不少");
    }

    @Test
    void differentTypeOnSameChainIsNotFolded() {
        Item upload = new Item("upload", chain("ARBITRARY_FILE_UPLOAD", null, CHAIN, "DEFAULT-4", FindingVerdict.PROVEN, 0.95, "HIGH"));
        Item write = new Item("write", chain("ARBITRARY_FILE_WRITE", null, CHAIN, "DEFAULT-5", FindingVerdict.PROVEN, 0.95, "HIGH"));

        Set<String> retained = retainedIds(plan(SastSinkDedupGate.Mode.ON, null, upload, write),
                Arrays.asList(upload, write));

        assertEquals(new HashSet<String>(Arrays.asList("upload", "write")), retained);
    }

    @Test
    void rowsThatDoNotLandVulnerabilityAreNeverRetainedOrFolded() {
        // 通道对「只落证据」的行返回 null：闸门看不到它们，也不会让它们占位
        Item evidenceOnly = new Item("negative", null);
        Item proven = new Item("proven", chain("SSRF", SINK, CHAIN, "DEFAULT-2", FindingVerdict.PROVEN, 0.95, "HIGH"));

        SastSinkDedupGate.ChannelPlan<Item> plan = plan(SastSinkDedupGate.Mode.ON, null, evidenceOnly, proven);

        assertEquals(SastSinkDedupGate.Reason.NOT_FOLDABLE, plan.decision(evidenceOnly).getReason());
        assertEquals(new HashSet<String>(Arrays.asList("negative", "proven")),
                retainedIds(plan, Arrays.asList(evidenceOnly, proven)), "只落证据的行照常落证据，闸门不动它");
        assertEquals(1, plan.stats().getParticipating(), "只落证据的行不占位：保留索引里只有漏洞行");
        assertEquals(1, plan.retainedIndex().sinkCount());
    }

    @Test
    void weakerVulnerabilityRowIsNotFoldedIntoEvidenceOnlyRow() {
        // 同链上判定更强的那条只落证据（负判定闸门 / 规则白名单），闸门看不到它；
        // 此时较弱但会落漏洞行的候选必须照常落行——它就是这个 sink 上唯一的漏洞行
        Item evidenceOnlyStrong = new Item("evidence", chain("SSRF", SINK, CHAIN, "DEFAULT-1", FindingVerdict.PROVEN, 0.95, "HIGH"));
        Item vulnerabilityRow = new Item("vuln", chain("SSRF", SINK, CHAIN, "DEFAULT-2", FindingVerdict.CANDIDATE, 0.45, "HIGH"));

        SastSinkDedupGate.ChannelPlan<Item> plan = SastSinkDedupGate.fixed(SastSinkDedupGate.Mode.ON).plan(
                "TEST", Arrays.asList(evidenceOnlyStrong, vulnerabilityRow),
                item -> item == evidenceOnlyStrong ? null : item.candidate, null);

        assertFalse(plan.fold(evidenceOnlyStrong));
        assertEquals(SastSinkDedupGate.Reason.RETAINED_STRONGEST, plan.decision(vulnerabilityRow).getReason());
        assertFalse(plan.fold(vulnerabilityRow));
    }

    // ------------------------------------------------------------ 无链信息

    @Test
    void rowWithoutChainInfoFoldsIntoSameSinkRetainedChain() {
        Item chainRow = new Item("chain", chain("SSRF", SINK, CHAIN, "DEFAULT-1", FindingVerdict.PROVEN, 0.95, "HIGH"));
        Item bareRow = new Item("bare", bare("SSRF", SINK, "java-ssrf", FindingVerdict.CANDIDATE, 0.45, "high"));

        SastSinkDedupGate.ChannelPlan<Item> plan = plan(SastSinkDedupGate.Mode.ON, null, chainRow, bareRow);

        assertEquals(SastSinkDedupGate.Reason.FOLD_NO_CHAIN_INFO, plan.decision(bareRow).getReason());
        assertEquals("DEFAULT-1", plan.decision(bareRow).getTargetRuleCode());
        assertFalse(plan.fold(chainRow));
    }

    @Test
    void strongerRowWithoutChainInfoIsKept() {
        Item chainRow = new Item("chain", chain("SSRF", SINK, CHAIN, "DEFAULT-1", FindingVerdict.CANDIDATE, 0.45, "HIGH"));
        Item bareRow = new Item("bare", bare("SSRF", SINK, "java-ssrf", FindingVerdict.PROVEN, 0.95, "high"));

        SastSinkDedupGate.ChannelPlan<Item> plan = plan(SastSinkDedupGate.Mode.ON, null, chainRow, bareRow);

        assertEquals(SastSinkDedupGate.Reason.KEPT_STRONGER, plan.decision(bareRow).getReason(),
                "折叠会让该 sink 的判定降级（可能跌破 AI 审计阈值），必须保留");
        assertFalse(plan.fold(bareRow));
    }

    @Test
    void rowsWithoutChainInfoOnDifferentLinesAreSeparateSinks() {
        Item line50 = new Item("l50", bare("SSRF", "SSRF|com.x.Svc|50", "r1", FindingVerdict.CANDIDATE, 0.45, "HIGH"));
        Item line80 = new Item("l80", bare("SSRF", "SSRF|com.x.Svc|80", "r2", FindingVerdict.CANDIDATE, 0.45, "HIGH"));

        Set<String> retained = retainedIds(plan(SastSinkDedupGate.Mode.ON, null, line50, line80),
                Arrays.asList(line50, line80));

        assertEquals(new HashSet<String>(Arrays.asList("l50", "l80")), retained);
    }

    @Test
    void rowsWithoutChainInfoOnSameSinkKeepOnlyTheStrongest() {
        Item weak = new Item("weak", bare("SSRF", SINK, "r1", FindingVerdict.CANDIDATE, 0.45, "HIGH"));
        Item strong = new Item("strong", bare("SSRF", SINK, "r2", FindingVerdict.CANDIDATE, 0.45, "CRITICAL"));

        Set<String> retained = retainedIds(plan(SastSinkDedupGate.Mode.ON, null, weak, strong),
                Arrays.asList(weak, strong));

        assertEquals(Collections.singleton("strong"), retained);
    }

    @Test
    void rowWithoutAnyIdentityIsNeverFolded() {
        Item anonymous = new Item("anon", chain("SSRF", null, null, "r", FindingVerdict.PROVEN, 0.95, "HIGH"));
        Item noType = new Item("notype", chain("  ", SINK, CHAIN, "r", FindingVerdict.PROVEN, 0.95, "HIGH"));
        Item other = new Item("other", chain("SSRF", SINK, CHAIN, "r2", FindingVerdict.PROVEN, 0.95, "HIGH"));

        SastSinkDedupGate.ChannelPlan<Item> plan = plan(SastSinkDedupGate.Mode.ON, null, anonymous, noType, other);

        assertEquals(SastSinkDedupGate.Reason.NOT_FOLDABLE, plan.decision(anonymous).getReason());
        assertEquals(SastSinkDedupGate.Reason.NOT_FOLDABLE, plan.decision(noType).getReason());
        assertFalse(plan.fold(anonymous));
        assertFalse(plan.fold(noType));
    }

    @Test
    void extractorFailureNeverFolds() {
        Item boom = new Item("boom", null);
        Item fine = new Item("fine", chain("SSRF", SINK, CHAIN, "r", FindingVerdict.PROVEN, 0.95, "HIGH"));

        SastSinkDedupGate.ChannelPlan<Item> plan = SastSinkDedupGate.fixed(SastSinkDedupGate.Mode.ON).plan(
                "TEST", Arrays.asList(boom, fine),
                item -> {
                    if (item == boom) {
                        throw new IllegalStateException("身份抽取失败");
                    }
                    return item.candidate;
                }, null);

        assertFalse(plan.fold(boom), "算不出身份时按不折叠处理：折叠是优化，不能丢行");
        assertFalse(plan.fold(fine));
    }

    // ------------------------------------------------------------ 跨通道

    private static SastSinkDedupGate.RetainedIndex cpgIndex(Item... cpgItems) {
        return plan(SastSinkDedupGate.Mode.ON, null, cpgItems).retainedIndex();
    }

    @Test
    void crossChannelFoldsRowWithoutChainInfoWhenUpstreamRetainedSameSink() {
        Item cpg = new Item("cpg", chain("SSRF", SINK, CHAIN, "DEFAULT-3", FindingVerdict.PROVEN, 0.95, "HIGH"));
        Item detector = new Item("detector", bare("SSRF", SINK, "java-ssrf", FindingVerdict.CANDIDATE, 0.45, "high"));

        SastSinkDedupGate.ChannelPlan<Item> plan = plan(SastSinkDedupGate.Mode.ON, cpgIndex(cpg), detector);

        assertEquals(SastSinkDedupGate.Reason.FOLD_CROSS_CHANNEL, plan.decision(detector).getReason());
        assertEquals("DEFAULT-3", plan.decision(detector).getTargetRuleCode());
        assertTrue(plan.fold(detector));
    }

    @Test
    void crossChannelFoldsIdenticalChain() {
        Item cpg = new Item("cpg", chain("SSRF", SINK, CHAIN, "DEFAULT-3", FindingVerdict.PROVEN, 0.95, "HIGH"));
        Item detector = new Item("detector", chain("SSRF", SINK, CHAIN, "java-ssrf", FindingVerdict.CANDIDATE, 0.45, "high"));

        SastSinkDedupGate.ChannelPlan<Item> plan = plan(SastSinkDedupGate.Mode.ON, cpgIndex(cpg), detector);

        assertEquals(SastSinkDedupGate.Reason.FOLD_CROSS_CHANNEL, plan.decision(detector).getReason());
    }

    @Test
    void crossChannelKeepsDifferentChainOfSameSink() {
        Item cpg = new Item("cpg", chain("SSRF", SINK, CHAIN, "DEFAULT-3", FindingVerdict.PROVEN, 0.95, "HIGH"));
        Item detector = new Item("detector",
                chain("SSRF", SINK, "entry->com.x.Svc.call", "java-ssrf", FindingVerdict.PROVEN, 0.95, "high"));

        SastSinkDedupGate.ChannelPlan<Item> plan = plan(SastSinkDedupGate.Mode.ON, cpgIndex(cpg), detector);

        assertEquals(SastSinkDedupGate.Reason.KEPT_CHAIN_DIFFERS, plan.decision(detector).getReason());
        assertFalse(plan.fold(detector));
    }

    @Test
    void crossChannelKeepsStrongerRow() {
        Item cpg = new Item("cpg", chain("SSRF", SINK, CHAIN, "DEFAULT-3", FindingVerdict.CANDIDATE, 0.45, "HIGH"));
        Item detector = new Item("detector", bare("SSRF", SINK, "java-ssrf", FindingVerdict.PROVEN, 0.95, "high"));

        SastSinkDedupGate.ChannelPlan<Item> plan = plan(SastSinkDedupGate.Mode.ON, cpgIndex(cpg), detector);

        assertEquals(SastSinkDedupGate.Reason.KEPT_STRONGER, plan.decision(detector).getReason());
        assertFalse(plan.fold(detector));
    }

    @Test
    void crossChannelLeavesSinkWithoutUpstreamCoverageAlone() {
        Item cpg = new Item("cpg", chain("SSRF", "SSRF|com.x.Other|50", CHAIN, "DEFAULT-3", FindingVerdict.PROVEN, 0.95, "HIGH"));
        Item detector = new Item("detector", bare("SSRF", SINK, "java-ssrf", FindingVerdict.CANDIDATE, 0.45, "high"));

        SastSinkDedupGate.ChannelPlan<Item> plan = plan(SastSinkDedupGate.Mode.ON, cpgIndex(cpg), detector);

        assertFalse(plan.fold(detector), "CPG 侧该 sink 没有保留行时，检测器行是唯一漏洞行");
        assertEquals(1, plan.stats().getParticipating());
    }

    // ------------------------------------------------------------ 模式

    @Test
    void shadowModeDecidesButNeverFoldsOrAdjusts() {
        Item strong = new Item("strong", chain("SSRF", SINK, CHAIN, "DEFAULT-12", FindingVerdict.PROVEN, 0.95, "HIGH"));
        Item weak = new Item("weak", chain("SSRF", SINK, CHAIN, "DEFAULT-2", FindingVerdict.CANDIDATE, 0.45, "CRITICAL"));

        SastSinkDedupGate.ChannelPlan<Item> plan = plan(SastSinkDedupGate.Mode.SHADOW, null, strong, weak);

        assertEquals(SastSinkDedupGate.Mode.SHADOW, plan.mode());
        assertTrue(plan.decision(weak).isFold(), "shadow 下判定照算，日志可对拍");
        assertFalse(plan.fold(weak), "shadow 下不执行折叠");
        assertNull(plan.severityFloor(strong), "shadow 下不调整严重度");
        assertEquals(1, plan.stats().getFolded());
    }

    @Test
    void offModeIsInert() {
        Item strong = new Item("strong", chain("SSRF", SINK, CHAIN, "DEFAULT-12", FindingVerdict.PROVEN, 0.95, "HIGH"));
        Item weak = new Item("weak", chain("SSRF", SINK, CHAIN, "DEFAULT-2", FindingVerdict.PROVEN, 0.95, "LOW"));

        SastSinkDedupGate.ChannelPlan<Item> plan = plan(SastSinkDedupGate.Mode.OFF, null, strong, weak);

        assertFalse(plan.fold(weak));
        assertEquals(SastSinkDedupGate.Reason.NOT_EVALUATED, plan.decision(weak).getReason(), "off 模式不做评估");
        assertFalse(plan.decision(weak).isFold());
        assertEquals(0, plan.stats().getFolded());
        assertTrue(plan.retainedIndex().isEmpty());
    }

    @Test
    void inertPlanNeverFolds() {
        Item item = new Item("item", chain("SSRF", SINK, CHAIN, "DEFAULT-12", FindingVerdict.PROVEN, 0.95, "HIGH"));

        SastSinkDedupGate.ChannelPlan<Item> plan = SastSinkDedupGate.ChannelPlan.inert();

        assertFalse(plan.fold(item));
        assertNull(plan.severityFloor(item));
        assertEquals(SastSinkDedupGate.Mode.OFF, plan.mode());
    }

    @Test
    void modeComesFromScanSastPropertiesLeniently() {
        SastScanProperties on = new SastScanProperties();
        on.setSinkDedupMode(" on ");
        assertEquals(SastSinkDedupGate.Mode.ON, new SastSinkDedupGate(on).mode());

        SastScanProperties off = new SastScanProperties();
        off.setSinkDedupMode("OFF");
        assertEquals(SastSinkDedupGate.Mode.OFF, new SastSinkDedupGate(off).mode());

        assertEquals(SastSinkDedupGate.Mode.SHADOW, new SastSinkDedupGate(new SastScanProperties()).mode(),
                "默认 shadow");
        assertEquals(SastSinkDedupGate.Mode.SHADOW, new SastSinkDedupGate(null).mode());

        SastScanProperties unknown = new SastScanProperties();
        unknown.setSinkDedupMode("maybe");
        assertEquals(SastSinkDedupGate.Mode.SHADOW, new SastSinkDedupGate(unknown).mode(),
                "无法识别的取值回落到 shadow，不会误开");
    }

    // ------------------------------------------------------------ 身份键

    @Test
    void typeNormalizationMatchesEngineConvention() {
        assertEquals("SQL_INJECTION", SastSinkDedupGate.normalizeType(" sql-injection "));
        assertEquals("SSRF", SastSinkDedupGate.normalizeType("ssrf"));
        assertEquals("", SastSinkDedupGate.normalizeType(null));
        assertEquals("", SastSinkDedupGate.normalizeType("   "));
    }

    @Test
    void classIdentityComesFromClassNameFirst() {
        assertEquals("com.x.Svc", SastSinkDedupGate.classIdentity("com.x.Svc", "whatever/Path.java"));
        assertEquals("com.x.Svc", SastSinkDedupGate.classIdentity("com/x/Svc", null));
        assertEquals("com.x.Svc", SastSinkDedupGate.classIdentity("com.x.Svc$Inner", null), "内部类归到外层类");
        assertEquals("com.x.Svc", SastSinkDedupGate.classIdentity("com.x.Svc$1", null));
    }

    @Test
    void classIdentityDerivedFromSourcePathMatchesClassName() {
        String expected = "com.x.Svc";

        assertEquals(expected, SastSinkDedupGate.classIdentity(null, "com/x/Svc.java"));
        assertEquals(expected, SastSinkDedupGate.classIdentity(null, "src/main/java/com/x/Svc.java"));
        assertEquals(expected, SastSinkDedupGate.classIdentity(null, "module-a/src/main/java/com/x/Svc.java"));
        assertEquals(expected, SastSinkDedupGate.classIdentity(null, "BOOT-INF/classes/com/x/Svc.class"));
        assertEquals(expected, SastSinkDedupGate.classIdentity(null, "BOOT-INF\\classes\\com\\x\\Svc.java"));
        assertEquals(expected, SastSinkDedupGate.classIdentity(null, "./src/main/java/com/x/Svc.java"));
    }

    @Test
    void testSourcesAndForeignFilesGetDistinctIdentities() {
        assertEquals("test:com.x.Svc", SastSinkDedupGate.classIdentity(null, "src/test/java/com/x/Svc.java"),
                "测试源码不与主源码同类名互相折叠");
        assertEquals("src.test.groovy.com.x.Svc",
                SastSinkDedupGate.classIdentity(null, "src/test/groovy/com/x/Svc.groovy"),
                "没有识别出源码根时整段路径进类身份，不会与主源码同类名折叠");
        assertEquals("app.a.b.py", SastSinkDedupGate.classIdentity(null, "app/a/b.py"), "非 Java 文件保留扩展名");
        assertEquals("mapper.UserMapper.xml", SastSinkDedupGate.classIdentity(null, "mapper/UserMapper.xml"),
                "XML 映射文件保留扩展名：不与同名 Java 类的 sink 互相折叠");
        assertEquals("my-src.main.java.com.x.Svc",
                SastSinkDedupGate.classIdentity(null, "my-src/main/java/com/x/Svc.java"), "源码根标记要求边界是路径分隔符");
        assertNull(SastSinkDedupGate.classIdentity(null, " "), "两边都没有信息时不参与折叠");
        assertNull(SastSinkDedupGate.classIdentity("Method 3444", null), "描述性节点标签不当类名用");
    }

    @Test
    void sinkKeyRequiresLineAndIdentity() {
        assertEquals("SSRF|com.x.Svc|50", SastSinkDedupGate.sinkKey("ssrf", "com.x.Svc", null, 50));
        assertEquals("SSRF|com.x.Svc|50", SastSinkDedupGate.sinkKey("ssrf", null, "src/main/java/com/x/Svc.java", 50),
                "类名表示与路径表示归一到同一个 sink");
        assertNull(SastSinkDedupGate.sinkKey("ssrf", "com.x.Svc", null, null), "没有行号：不参与折叠");
        assertNull(SastSinkDedupGate.sinkKey("ssrf", "com.x.Svc", null, 0));
        assertNull(SastSinkDedupGate.sinkKey(null, "com.x.Svc", null, 50));
        assertNull(SastSinkDedupGate.sinkKey("ssrf", null, null, 50));
    }

    @Test
    void evidenceChainKeyUsesNodeIdentityOnly() {
        EvidenceStep source = new EvidenceStep();
        source.setLogicalId("com.x.Web.handle");
        source.setRole("SOURCE");
        EvidenceStep sink = new EvidenceStep();
        sink.setFile("com/x/Svc.java");
        sink.setMethodName("call");
        sink.setLine(50);
        sink.setRole("SINK");

        assertEquals("com.x.Web.handle->com/x/Svc.java#call#50",
                SastSinkDedupGate.evidenceChainKey(Arrays.asList(source, sink)));
        assertNull(SastSinkDedupGate.evidenceChainKey(null));
        assertNull(SastSinkDedupGate.evidenceChainKey(Collections.<EvidenceStep>emptyList()));
        assertNull(SastSinkDedupGate.evidenceChainKey(Collections.singletonList(new EvidenceStep())),
                "没有任何可识别节点 = 没有链信息");
    }

    @Test
    void candidateOfFindingDerivesSinkAndChain() {
        EvidenceStep sink = new EvidenceStep();
        sink.setLogicalId("com.x.Svc.call");
        UnifiedFinding finding = new UnifiedFinding();
        finding.setType("ssrf");
        finding.setFile("src/main/java/com/x/Svc.java");
        finding.setLine(50);
        finding.setRuleCode("py-ssrf");
        finding.setProofStatus(FindingVerdict.PROVEN);
        finding.setEvidence(Collections.singletonList(sink));

        SastSinkDedupGate.Candidate candidate = SastSinkDedupGate.candidateOf(finding);

        assertEquals("SSRF", candidate.getType());
        assertEquals("SSRF|com.x.Svc|50", candidate.getSinkKey());
        assertEquals("com.x.Svc.call", candidate.getChainKey());
        assertEquals(FindingVerdict.PROVEN, candidate.getVerdict());
        assertNull(SastSinkDedupGate.candidateOf(null));
    }

    // ------------------------------------------------------------ 落库循环：保留行没落成时不丢行

    /** 记录每次落库调用（顺序 + 结果）的 writer：名单上的行「落库失败」，其余落成漏洞行。 */
    private static class Recorder implements SastSinkDedupGate.RowWriter<Item> {
        private final List<String> calls = new ArrayList<String>();
        private final Set<String> failing = new HashSet<String>();

        Recorder(String... failingIds) {
            failing.addAll(Arrays.asList(failingIds));
        }

        @Override
        public boolean write(Item item) {
            calls.add(item.id);
            return !failing.contains(item.id);
        }
    }

    @Test
    void foldedRowIsStillWrittenWhenTheEarlierRetainedRowDidNotLand() {
        Item retained = new Item("kept", chain("SSRF", SINK, CHAIN, "DEFAULT-12", FindingVerdict.PROVEN, 0.95, "HIGH"));
        Item folded = new Item("folded", chain("SSRF", SINK, CHAIN, "DEFAULT-11", FindingVerdict.CANDIDATE, 0.45, "HIGH"));
        Recorder recorder = new Recorder("kept");

        SastSinkDedupGate.FoldExecution<Item> execution = SastSinkDedupGate.persistAll(
                plan(SastSinkDedupGate.Mode.ON, null, retained, folded),
                Arrays.asList(retained, folded), recorder);

        assertEquals(Arrays.asList("kept", "folded"), recorder.calls, "保留行没落成：被折叠的行照常落库");
        assertEquals(1, execution.getFallbacks());
        assertEquals(0, execution.getDropped());
    }

    @Test
    void foldedRowIsStillWrittenWhenTheLaterRetainedRowDidNotLand() {
        Item folded = new Item("folded", chain("SSRF", SINK, CHAIN, "DEFAULT-11", FindingVerdict.CANDIDATE, 0.45, "HIGH"));
        Item retained = new Item("kept", chain("SSRF", SINK, CHAIN, "DEFAULT-12", FindingVerdict.PROVEN, 0.95, "HIGH"));
        Recorder recorder = new Recorder("kept");

        SastSinkDedupGate.FoldExecution<Item> execution = SastSinkDedupGate.persistAll(
                plan(SastSinkDedupGate.Mode.ON, null, folded, retained),
                Arrays.asList(folded, retained), recorder);

        assertEquals(Arrays.asList("kept", "folded"), recorder.calls, "先挂起等保留行的结果；保留行没落成就回退落库");
        assertEquals(1, execution.getFallbacks());
        assertEquals(0, execution.getDropped());
    }

    @Test
    void foldedRowsAreDroppedOnlyOnceTheRetainedRowHasLanded() {
        Item folded = new Item("folded", chain("SSRF", SINK, CHAIN, "DEFAULT-11", FindingVerdict.CANDIDATE, 0.45, "HIGH"));
        Item retained = new Item("kept", chain("SSRF", SINK, CHAIN, "DEFAULT-12", FindingVerdict.PROVEN, 0.95, "HIGH"));
        Recorder recorder = new Recorder();

        SastSinkDedupGate.FoldExecution<Item> execution = SastSinkDedupGate.persistAll(
                plan(SastSinkDedupGate.Mode.ON, null, folded, retained),
                Arrays.asList(folded, retained), recorder);

        assertEquals(Collections.singletonList("kept"), recorder.calls);
        assertEquals(1, execution.getDropped(), "保留行落库成功后才真正丢弃被折叠的行");
        assertEquals(0, execution.getFallbacks());
        assertTrue(execution.landed(retained));
        assertFalse(execution.landed(folded));
    }

    @Test
    void rowsWaitingForAnUnreachedRetainedRowAreWrittenWhenTheLoopAborts() {
        Item folded = new Item("folded", chain("SSRF", SINK, CHAIN, "DEFAULT-11", FindingVerdict.CANDIDATE, 0.45, "HIGH"));
        Item poison = new Item("poison", chain("SSRF", SINK, "other", "DEFAULT-5", FindingVerdict.PROVEN, 0.95, "HIGH"));
        Item retained = new Item("kept", chain("SSRF", SINK, CHAIN, "DEFAULT-12", FindingVerdict.PROVEN, 0.95, "HIGH"));
        Recorder recorder = new Recorder() {
            @Override
            public boolean write(Item item) {
                super.write(item);
                if (item == poison) {
                    throw new IllegalStateException("这一行落库时抛出，循环中止");
                }
                return true;
            }
        };
        SastSinkDedupGate.ChannelPlan<Item> plan = plan(SastSinkDedupGate.Mode.ON, null, folded, poison, retained);

        assertThrows(IllegalStateException.class,
                () -> SastSinkDedupGate.persistAll(plan, Arrays.asList(folded, poison, retained), recorder));

        assertEquals(Arrays.asList("poison", "folded"), recorder.calls,
                "异常照旧抛出；保留行没轮到，等它的被折叠行必须落库");
    }

    @Test
    void rowsFoldedIntoAnUpstreamCoveredRowAreCoveredToo() {
        // Y 在通道内保留（X 折叠进它），Y 自己又被上游同链保留行覆盖 → X 同样被上游覆盖
        Item upstream = new Item("cpg", chain("SSRF", SINK, CHAIN, "DEFAULT-3", FindingVerdict.PROVEN, 0.95, "HIGH"));
        SastSinkDedupGate.RetainedIndex index = cpgIndex(upstream);
        Item covered = new Item("covered", chain("SSRF", SINK, CHAIN, "DEFAULT-2", FindingVerdict.CANDIDATE, 0.45, "HIGH"));
        Item folded = new Item("folded", chain("SSRF", SINK, CHAIN, "DEFAULT-9", FindingVerdict.CANDIDATE, 0.45, "HIGH"));

        List<List<Item>> orders = new ArrayList<List<Item>>();
        orders.add(Arrays.asList(folded, covered));
        orders.add(Arrays.asList(covered, folded));
        for (List<Item> order : orders) {
            Recorder recorder = new Recorder();
            SastSinkDedupGate.ChannelPlan<Item> plan = plan(SastSinkDedupGate.Mode.ON, index,
                    order.toArray(new Item[0]));
            assertEquals(SastSinkDedupGate.Reason.FOLD_CROSS_CHANNEL, plan.decision(covered).getReason());
            assertEquals(SastSinkDedupGate.Reason.FOLD_SAME_CHAIN, plan.decision(folded).getReason());

            SastSinkDedupGate.FoldExecution<Item> execution = SastSinkDedupGate.persistAll(plan, order, recorder);

            assertTrue(recorder.calls.isEmpty(), "两条都被上游覆盖，与输入顺序无关: " + order);
            assertEquals(2, execution.getDropped());
        }
    }

    @Test
    void indexHandedDownstreamOnlyCoversSinksWhoseRetainedRowLanded() {
        Item landed = new Item("landed",
                chain("SSRF", "SSRF|com.x.A|1", "a->b", "DEFAULT-1", FindingVerdict.PROVEN, 0.95, "HIGH"));
        Item notLanded = new Item("notLanded",
                chain("SSRF", "SSRF|com.x.B|2", "c->d", "DEFAULT-2", FindingVerdict.PROVEN, 0.95, "HIGH"));
        SastSinkDedupGate.ChannelPlan<Item> upstream = plan(SastSinkDedupGate.Mode.ON, null, landed, notLanded);
        SastSinkDedupGate.RetainedIndex index = upstream.retainedIndex(item -> item != notLanded);

        Item atLandedSink = new Item("atLanded",
                bare("SSRF", "SSRF|com.x.A|1", "java-ssrf", FindingVerdict.CANDIDATE, 0.45, "HIGH"));
        assertEquals(SastSinkDedupGate.Reason.FOLD_CROSS_CHANNEL,
                plan(SastSinkDedupGate.Mode.ON, index, atLandedSink).decision(atLandedSink).getReason());

        Item atFailedSink = new Item("atFailed",
                bare("SSRF", "SSRF|com.x.B|2", "java-ssrf", FindingVerdict.CANDIDATE, 0.45, "HIGH"));
        assertEquals(SastSinkDedupGate.Reason.RETAINED_STRONGEST,
                plan(SastSinkDedupGate.Mode.ON, index, atFailedSink).decision(atFailedSink).getReason(),
                "保留行没落成的 sink 不算已被上游覆盖：下游同 sink 的行照常落");
    }

    @Test
    void shadowAndInertPlansWriteEveryRowInInputOrder() {
        Item first = new Item("first", chain("SSRF", SINK, CHAIN, "DEFAULT-11", FindingVerdict.CANDIDATE, 0.45, "HIGH"));
        Item second = new Item("second", chain("SSRF", SINK, CHAIN, "DEFAULT-12", FindingVerdict.PROVEN, 0.95, "HIGH"));
        List<Item> items = Arrays.asList(first, second);

        Recorder shadow = new Recorder();
        SastSinkDedupGate.FoldExecution<Item> shadowExecution = SastSinkDedupGate.persistAll(
                plan(SastSinkDedupGate.Mode.SHADOW, null, first, second), items, shadow);
        assertEquals(Arrays.asList("first", "second"), shadow.calls);
        assertEquals(0, shadowExecution.getDropped());

        Recorder inert = new Recorder();
        SastSinkDedupGate.persistAll(SastSinkDedupGate.ChannelPlan.<Item>inert(), items, inert);
        assertEquals(Arrays.asList("first", "second"), inert.calls);
    }

    // ------------------------------------------------------------ 不变量

    @Test
    void dominanceInvariantHoldsUnderPermutation() {
        // 对每个 (类型, 链) 等价类：保留行恰好一条，且判定不低于、置信度不低于等价类里任何一行
        String[] chains = {"c1", "c2", "c3"};
        FindingVerdict[] verdicts = {FindingVerdict.PROVEN, FindingVerdict.CANDIDATE};
        double[] confidences = {0.45, 0.7, 0.95};
        String[] severities = {"LOW", "HIGH", "CRITICAL"};
        List<Item> items = new ArrayList<Item>();
        int id = 0;
        for (String chainKey : chains) {
            for (int rule = 0; rule < 6; rule++) {
                items.add(new Item("i" + (id++), chain("SSRF", SINK, chainKey, "DEFAULT-" + rule,
                        verdicts[rule % verdicts.length], confidences[rule % confidences.length],
                        severities[rule % severities.length])));
            }
        }
        // 同 sink 上没有链信息的行：一条比所有带链保留行都强（保留），其余折叠
        Double[] bareConfidences = {null, 0.3, 0.95, 0.99};
        for (int i = 0; i < bareConfidences.length; i++) {
            items.add(new Item("bareA" + i,
                    bare("SSRF", SINK, "java-ssrf", FindingVerdict.PROVEN, bareConfidences[i], "high")));
        }
        // 另一个 sink 只有没链信息的行：组内只留最强
        for (int i = 0; i < 5; i++) {
            items.add(new Item("bareB" + i, bare("SSRF", "SSRF|com.x.Svc|99", "java-ssrf",
                    i % 2 == 0 ? FindingVerdict.PROVEN : FindingVerdict.CANDIDATE,
                    confidences[i % confidences.length], severities[i % severities.length])));
        }
        Set<String> canonical = retainedIds(plan(SastSinkDedupGate.Mode.ON, null, items.toArray(new Item[0])), items);
        // 三条链各一条 + 比带链保留行都强的那条无链行 + 另一个 sink 的最强一条
        assertEquals(5, canonical.size());

        Random random = new Random(20261209L);
        List<Item> shuffled = new ArrayList<Item>(items);
        for (int round = 0; round < 50; round++) {
            java.util.Collections.shuffle(shuffled, random);
            SastSinkDedupGate.ChannelPlan<Item> plan = plan(SastSinkDedupGate.Mode.ON, null, shuffled.toArray(new Item[0]));
            assertEquals(canonical, retainedIds(plan, shuffled), "保留集合与输入顺序无关");
            assertNoWeakenedRetention(shuffled, plan);
        }
    }

    /** 不变量：任何被折叠行，都能在同一等价类里找到一条保留行，其判定与置信度不低于它。 */
    private static void assertNoWeakenedRetention(List<Item> items, SastSinkDedupGate.ChannelPlan<Item> plan) {
        for (Item folded : items) {
            if (!plan.decision(folded).isFold()) {
                continue;
            }
            boolean covered = false;
            for (Item kept : items) {
                if (plan.decision(kept).isFold()) {
                    continue;
                }
                boolean sameChain = kept.candidate.getChainKey() != null
                        && kept.candidate.getChainKey().equals(folded.candidate.getChainKey())
                        && kept.candidate.getType().equals(folded.candidate.getType());
                boolean sameSink = folded.candidate.getSinkKey() != null
                        && folded.candidate.getSinkKey().equals(kept.candidate.getSinkKey());
                if ((sameChain || sameSink) && !isStronger(folded.candidate, kept.candidate)) {
                    covered = true;
                    break;
                }
            }
            assertTrue(covered, "被折叠的行必须被某条保留行覆盖: " + folded.id);
        }
    }

    private static boolean isStronger(SastSinkDedupGate.Candidate candidate, SastSinkDedupGate.Candidate anchor) {
        int candidateVerdict = verdictOrder(candidate.getVerdict());
        int anchorVerdict = verdictOrder(anchor.getVerdict());
        if (candidateVerdict != anchorVerdict) {
            return candidateVerdict > anchorVerdict;
        }
        return effectiveConfidence(candidate) > effectiveConfidence(anchor) + 1e-9;
    }

    /** 测试侧独立实现的「落库口径可信度」（缺失取静态刻度 + 判定上限），作为闸门的对照。 */
    private static double effectiveConfidence(SastSinkDedupGate.Candidate candidate) {
        FindingVerdict verdict = candidate.getVerdict();
        Double raw = candidate.getConfidence();
        double value = raw != null ? raw.doubleValue()
                : com.codeaudit.code_audit_backend.audit.cpg.taint.TaintConfidencePolicy
                        .staticVerdictConfidence(verdict);
        if (verdict == FindingVerdict.CANDIDATE) {
            value = Math.min(value, com.codeaudit.code_audit_backend.analysis.ConfidenceScoreDefaults.CANDIDATE_CAP);
        } else if (verdict == FindingVerdict.SANITIZED || verdict == FindingVerdict.NOT_REACHABLE) {
            value = Math.min(value, com.codeaudit.code_audit_backend.analysis.ConfidenceScoreDefaults.NEGATIVE_CAP);
        }
        return value;
    }

    private static int verdictOrder(FindingVerdict verdict) {
        if (verdict == FindingVerdict.PROVEN) {
            return 3;
        }
        if (verdict == FindingVerdict.CANDIDATE) {
            return 2;
        }
        return verdict == FindingVerdict.INCONCLUSIVE ? 1 : 0;
    }
}
