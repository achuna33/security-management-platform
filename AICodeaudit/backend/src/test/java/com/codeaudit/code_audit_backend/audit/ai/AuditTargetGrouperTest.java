package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.model.VulnerabilityAuditPath;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 语义分组器单测：16678 场景（同 finding 大量同 root/sink 链路）折叠为组 target，
 * 组内代表=最深链；不可解析路径不参与合并。
 */
class AuditTargetGrouperTest {

    private final CallChainCodeExtractor extractor = new CallChainCodeExtractor();
    private final AuditTargetGrouper grouper = new AuditTargetGrouper(extractor);

    @Test
    void sameRootSinkFindingFoldIntoOneGroupWithDeepestRepresentative() {
        // 3 条同 root/sink 的链（中段不同，模拟 AVUL-SAST-00016678 的同组链路）
        AuditTargetGrouper.GroupMember shortChain = member(vuln(101L), path(11L, 3,
                chain("root()V", "mid1()V", "sink()V")));
        AuditTargetGrouper.GroupMember deepChain = member(vuln(102L), path(12L, 7,
                chain("root()V", "a()V", "b()V", "c()V", "d()V", "e()V", "sink()V")));
        AuditTargetGrouper.GroupMember midChain = member(vuln(103L), path(13L, 5,
                chain("root()V", "x()V", "y()V", "sink()V")));

        List<AuditTargetGrouper.PathAuditGroup> groups =
                grouper.groupTargets(Arrays.asList(shortChain, deepChain, midChain));

        assertEquals(1, groups.size());
        AuditTargetGrouper.PathAuditGroup group = groups.get(0);
        assertEquals(3, group.size());
        // 代表=跳数最深（7 跳）
        assertEquals(Long.valueOf(12L), group.getRepresentative().getPath().getId());
        assertEquals(2, group.getMembers().size());
    }

    @Test
    void differentRootOrSinkStaysSeparate() {
        AuditTargetGrouper.GroupMember rootA = member(vuln(201L), path(21L, 4,
                chain("rootA()V", "m()V", "sink()V")));
        AuditTargetGrouper.GroupMember rootB = member(vuln(202L), path(22L, 4,
                chain("rootB()V", "m()V", "sink()V")));
        AuditTargetGrouper.GroupMember sinkB = member(vuln(203L), path(23L, 4,
                chain("rootA()V", "m()V", "sinkB()V")));

        List<AuditTargetGrouper.PathAuditGroup> groups =
                grouper.groupTargets(Arrays.asList(rootA, rootB, sinkB));

        assertEquals(3, groups.size());
    }

    @Test
    void differentFindingOrProofStatusStaysSeparate() {
        VulnerabilityDTO otherFinding = vuln(301L);
        otherFinding.setFindingId(999L);
        VulnerabilityDTO inconclusive = vuln(302L);
        inconclusive.setProofStatus("INCONCLUSIVE");

        List<AuditTargetGrouper.PathAuditGroup> groups = grouper.groupTargets(Arrays.asList(
                member(vuln(300L), path(31L, 4, chain("r()V", "s()V"))),
                member(otherFinding, path(32L, 4, chain("r()V", "s()V"))),
                member(inconclusive, path(33L, 4, chain("r()V", "s()V")))));

        assertEquals(3, groups.size());
    }

    @Test
    void unparseableCallGraphBecomesSoloGroup() {
        AuditTargetGrouper.GroupMember synthetic = member(vuln(401L), path(41L, 0, "{}"));
        AuditTargetGrouper.GroupMember parseable = member(vuln(402L), path(42L, 2,
                chain("r()V", "s()V")));

        List<AuditTargetGrouper.PathAuditGroup> groups =
                grouper.groupTargets(Arrays.asList(synthetic, parseable));

        assertEquals(2, groups.size());
        for (AuditTargetGrouper.PathAuditGroup group : groups) {
            // 合成路径不与可解析路径合并
            assertTrue(group.size() == 1);
        }
    }

    @Test
    void groupKeyIsDeterministicAndSensitiveToDimensions() {
        String base = AuditTargetGrouper.semanticGroupKey(7L, "fid:1", "r()V", "s()V", "PROVEN");
        assertEquals(base, AuditTargetGrouper.semanticGroupKey(7L, "fid:1", "r()V", "s()V", "PROVEN"));
        assertNotEquals(base, AuditTargetGrouper.semanticGroupKey(8L, "fid:1", "r()V", "s()V", "PROVEN"));
        assertNotEquals(base, AuditTargetGrouper.semanticGroupKey(7L, "fid:2", "r()V", "s()V", "PROVEN"));
        assertNotEquals(base, AuditTargetGrouper.semanticGroupKey(7L, "fid:1", "r2()V", "s()V", "PROVEN"));
        assertNotEquals(base, AuditTargetGrouper.semanticGroupKey(7L, "fid:1", "r()V", "s()V", "CANDIDATE"));
    }

    @Test
    void buildGroupCallGraphJsonMergesChainsUnderMapperCallerGraph() {
        String representative = chain("r()V", "m1()V", "s()V");
        List<VulnerabilityAuditPath> members = Arrays.asList(
                path(51L, 3, chain("r()V", "m2()V", "s()V")),
                path(52L, 3, chain("r()V", "m3()V", "s()V")));

        String merged = AuditTargetGrouper.buildGroupCallGraphJson(representative, members, 20);

        assertTrue(merged.contains("mapperCallerGraph"));
        assertTrue(merged.contains("chains"));
        assertTrue(!merged.contains("\"truncated\":true"));
        // 现有 parseCallGraphVariants 能解析出全部 3 条路径（外层主链 + 2 条成员链）
        List<java.util.Map<String, Object>> variants = extractor.parseCallGraphVariants(merged);
        assertEquals(3, variants.size());
    }

    @Test
    void buildGroupCallGraphJsonCapsAndMarksTruncated() {
        String representative = chain("r()V", "s()V");
        List<VulnerabilityAuditPath> members = Arrays.asList(
                path(61L, 2, chain("r()V", "a()V", "s()V")),
                path(62L, 2, chain("r()V", "b()V", "s()V")));

        String merged = AuditTargetGrouper.buildGroupCallGraphJson(representative, members, 1);

        assertTrue(merged.contains("\"truncated\":true"));
        List<java.util.Map<String, Object>> variants = extractor.parseCallGraphVariants(merged);
        // 外层主链 + 1 条被保留成员链（cap=1）
        assertEquals(2, variants.size());
    }

    @Test
    void buildGroupCallGraphJsonPassesThroughWhenNoMembers() {
        String representative = chain("r()V", "s()V");
        assertEquals(representative,
                AuditTargetGrouper.buildGroupCallGraphJson(representative, null, 20));
        assertEquals(representative,
                AuditTargetGrouper.buildGroupCallGraphJson(representative,
                        Arrays.<VulnerabilityAuditPath>asList(), 20));
    }

    // ── W1（AVUL-SAST-00022004 复发形态整改）：组键入口锚化 ────────────────────

    @Test
    void entryAnchoredKeyKeepsSameEntryChainsTogether() {
        AuditTargetGrouper anchored = grouperWith(headAnchorResolver(true));
        // 两条同入口（avatar）全链、中段不同：锚命中且相同 → 照旧折叠为一组
        List<AuditTargetGrouper.PathAuditGroup> groups = anchored.groupTargets(Arrays.asList(
                member(vuln(501L), path(51L, 3, chain(
                        "com.acme.resource.FileController.avatar(...)V", "m1()V", "sink()V"))),
                member(vuln(502L), path(52L, 3, chain(
                        "com.acme.resource.FileController.avatar(...)V", "m2()V", "sink()V")))));

        assertEquals(1, groups.size());
        assertEquals(2, groups.get(0).size());
    }

    @Test
    void differentEntryFullChainsStaySeparateUnderAnchoredKey() {
        AuditTargetGrouper anchored = grouperWith(headAnchorResolver(true));
        // avatar 与 upload 两条不同入口全链：锚不同 → 不同组
        List<AuditTargetGrouper.PathAuditGroup> groups = anchored.groupTargets(Arrays.asList(
                member(vuln(511L), path(61L, 3, chain(
                        "com.acme.resource.FileController.avatar(...)V", "m()V", "sink()V"))),
                member(vuln(512L), path(62L, 3, chain(
                        "com.acme.resource.FileController.upload(...)V", "m()V", "sink()V")))));

        assertEquals(2, groups.size());
    }

    @Test
    void truncatedChainsWithFactsAvailableBecomeSolo() {
        AuditTargetGrouper anchored = grouperWith(nullAnchorResolver(true));
        // 整改核心场景（00022004 复发形态）：两条截断链（save → write，无 Controller 节点）
        // 旧口径下 root/sink 全同会折叠成一组并共享 POC；入口事实可得但链上无命中 → 各自 solo
        List<AuditTargetGrouper.PathAuditGroup> groups = anchored.groupTargets(Arrays.asList(
                member(vuln(521L), path(71L, 2, chain(
                        "com.acme.resource.FileStorageService.save(...)V", "java.nio.file.Files.write(...)V"))),
                member(vuln(522L), path(72L, 2, chain(
                        "com.acme.resource.FileStorageService.save(...)V", "java.nio.file.Files.write(...)V")))));

        assertEquals(2, groups.size());
        for (AuditTargetGrouper.PathAuditGroup group : groups) {
            assertEquals(1, group.size());
        }
    }

    @Test
    void truncatedChainsFallBackToLegacyKeyWhenFactsUnavailable() {
        // 事实不可得（清单空/服务缺席/开关关）→ 回落旧口径：同 root/sink 截断链仍折叠成组
        // （诚实面：无事实不裁决，成本与行为不变）
        AuditTargetGrouper noFacts = grouperWith(nullAnchorResolver(false));
        List<AuditTargetGrouper.PathAuditGroup> groups = noFacts.groupTargets(Arrays.asList(
                member(vuln(531L), path(81L, 2, chain(
                        "com.acme.resource.FileStorageService.save(...)V", "java.nio.file.Files.write(...)V"))),
                member(vuln(532L), path(82L, 2, chain(
                        "com.acme.resource.FileStorageService.save(...)V", "java.nio.file.Files.write(...)V")))));

        assertEquals(1, groups.size());
    }

    @Test
    void absentResolverFallsBackToLegacyKey() {
        // 解析器缺席（未装配）= 整改前行为：同 root/sink 仍成组（既有测试基线回归保障）
        AuditTargetGrouper legacy = new AuditTargetGrouper(extractor);
        List<AuditTargetGrouper.PathAuditGroup> groups = legacy.groupTargets(Arrays.asList(
                member(vuln(541L), path(91L, 2, chain(
                        "com.acme.resource.FileStorageService.save(...)V", "java.nio.file.Files.write(...)V"))),
                member(vuln(542L), path(92L, 2, chain(
                        "com.acme.resource.FileStorageService.save(...)V", "java.nio.file.Files.write(...)V")))));

        assertEquals(1, groups.size());
    }

    // ---- fixtures ----

    /** 带 stub 解析器的组器：available 控制事实可得性，anchorOf 取链首为锚（全链形态）。 */
    private AuditTargetGrouper grouperWith(ChainEntryAnchorResolver resolver) {
        AuditTargetGrouper grouper = new AuditTargetGrouper(extractor);
        grouper.entryAnchorResolver = resolver;
        return grouper;
    }

    /** 全链 stub：锚 = 链首节点 logicalSignature（链首即入口的形态，与旧链首口径同值）。 */
    private static ChainEntryAnchorResolver headAnchorResolver(final boolean available) {
        return new ChainEntryAnchorResolver() {
            @Override
            public boolean entryFactsAvailable(Long projectId) {
                return available;
            }

            @Override
            public String entryAnchorOf(Long projectId, List<CallChainNode> nodes) {
                if (!available || nodes == null || nodes.isEmpty()) {
                    return null;
                }
                return nodes.get(0).getLogicalSignature();
            }
        };
    }

    /** 截断链 stub：事实可得时也无命中（恒 null）；available=false 模拟清单空/服务缺席。 */
    private static ChainEntryAnchorResolver nullAnchorResolver(final boolean available) {
        return new ChainEntryAnchorResolver() {
            @Override
            public boolean entryFactsAvailable(Long projectId) {
                return available;
            }

            @Override
            public String entryAnchorOf(Long projectId, List<CallChainNode> nodes) {
                return null;
            }
        };
    }

    private static AuditTargetGrouper.GroupMember member(VulnerabilityDTO vuln, VulnerabilityAuditPath path) {
        return new AuditTargetGrouper.GroupMember(vuln, path, 1);
    }

    private static VulnerabilityDTO vuln(Long id) {
        VulnerabilityDTO vuln = new VulnerabilityDTO();
        vuln.setId(id);
        vuln.setProjectId(7L);
        vuln.setFindingId(16678L);
        vuln.setProofStatus("CANDIDATE");
        vuln.setType("TEMPLATE_INJECTION");
        return vuln;
    }

    private static VulnerabilityAuditPath path(Long id, int hops, String callGraphJson) {
        VulnerabilityAuditPath path = new VulnerabilityAuditPath();
        path.setId(id);
        path.setVulnerabilityId(1000L + id);
        path.setPathIndex(1);
        path.setPathKeyHash("hash-" + id);
        path.setCallGraphJson(callGraphJson);
        StringBuilder rel = new StringBuilder("n0");
        for (int i = 1; i < hops; i++) {
            rel.append("->n").append(i);
        }
        path.setRelationship(rel.toString());
        return path;
    }

    /** 构造 parseCallChainNodes 可解析的单链 callGraph JSON（root 在首、sink 在末）。 */
    private static String chain(String... logicalIds) {
        StringBuilder json = new StringBuilder("{");
        StringBuilder rel = new StringBuilder();
        for (int i = 0; i < logicalIds.length; i++) {
            String var = "n" + i;
            if (i > 0) {
                rel.append("->");
            }
            rel.append(var);
            json.append("\"").append(var).append("\":{\"properties\":{\"logicalId\":\"")
                    .append(logicalIds[i])
                    .append("\",\"name\":\"m").append(i).append("\"}},");
        }
        json.append("\"relationship\":\"").append(rel).append("\"}");
        return json.toString();
    }

    @Test
    void appendChainsMarksTruncatedWhenMoreSiblingsExistThanLoaded() {
        // 成员已按上限取满 20 条；库里同 finding 的兄弟链路共 67 条——只看列表长度看不出「还有更多」
        List<String> members = new java.util.ArrayList<String>();
        for (int i = 0; i < 20; i++) {
            members.add(chain("r()V", "m" + i + "()V", "s()V"));
        }
        String merged = AuditTargetGrouper.appendChainsToCallGraphJson(
                chain("r()V", "m0()V", "s()V"), members, 20, 67L);
        assertTrue(merged.contains("\"truncated\":true"));
        assertTrue(merged.contains("\"total\":68"));

        // 全部装得下：不标注截断，总数照样写入
        String all = AuditTargetGrouper.appendChainsToCallGraphJson(
                chain("r()V", "s()V"), Arrays.asList(chain("r()V", "a()V", "s()V")), 20, 1L);
        assertTrue(all.contains("\"truncated\":false"));
        assertTrue(all.contains("\"total\":2"));

        // 3 参版本不知道总数：不写 total，原有行为不变
        String threeArg = AuditTargetGrouper.appendChainsToCallGraphJson(
                chain("r()V", "s()V"), Arrays.asList(chain("r()V", "a()V", "s()V")), 20);
        assertTrue(!threeArg.contains("\"total\""));
    }
}
