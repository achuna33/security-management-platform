package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.analysis.DiscoverySources;
import com.codeaudit.code_audit_backend.model.AuditChainEntity;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.AuditChainRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 跨引擎发现合并（TODO-159 / A1）验收：
 * 双源同 sink 同链 → 1 行 HYBRID + 证据指针并集；幂等（INV-A6，重跑零变化、不删行）；
 * 同 sink 不同链 → VARIANT_OF 不合并；无链行 file+line+method 兜底；开关关闭不写库；
 * DiscoverySources 契约（取值只增、空值视为 SAST、HYBRID 为合并服务专属）。
 */
class CrossStreamMergeServiceTest {

    private VulnerabilityRepository vulnerabilityRepository;
    private AuditChainRepository auditChainRepository;
    private CrossStreamMergeService service;
    private final ObjectMapper objectMapper = new ObjectMapper();

    @BeforeEach
    void setUp() {
        vulnerabilityRepository = mock(VulnerabilityRepository.class);
        auditChainRepository = mock(AuditChainRepository.class);
        service = new CrossStreamMergeService(
                vulnerabilityRepository, auditChainRepository, objectMapper);
        ReflectionTestUtils.setField(service, "enabled", true);
        when(vulnerabilityRepository.findByProjectId(anyLong()))
                .thenReturn(Collections.<Vulnerability>emptyList());
        when(auditChainRepository.findByProjectIdOrderByIdAsc(anyLong()))
                .thenReturn(Collections.<AuditChainEntity>emptyList());
    }

    private static Vulnerability vuln(long id, String source, String file, String line, String method) {
        Vulnerability v = new Vulnerability();
        v.setId(id);
        v.setDiscoverySource(source);
        v.setFile(file);
        v.setLine(line);
        v.setMethodName(method);
        v.setType("SQL_INJECTION");
        v.setFindingFingerprint("fp-" + id);
        return v;
    }

    private static AuditChainEntity chain(long id, Long vulnerabilityId, String chainId) {
        AuditChainEntity e = new AuditChainEntity();
        e.setId(id);
        e.setVulnerabilityId(vulnerabilityId);
        e.setChainId(chainId);
        e.setProjectId(72L);
        return e;
    }

    @Test
    void sameSinkSameChainMergesToHybridWithEvidenceUnionAndKeepsBothRows() {
        // SAST 行 1 与 LLM 行 2 同 sink 同 chainId → 合并：主行（SAST，id 小）标 HYBRID，
        // 证据信封记 crossStreamMerge 指针；被合并行【不删除】（INV-A6：指纹集不丢）
        Vulnerability sast = vuln(1L, null, "src/User.java", "10", "login");   // 空 source=SAST
        Vulnerability llm = vuln(2L, "LLM", "src/User.java", "10", "login");
        when(vulnerabilityRepository.findByProjectId(72L)).thenReturn(Arrays.asList(sast, llm));
        when(auditChainRepository.findByProjectIdOrderByIdAsc(72L))
                .thenReturn(Arrays.asList(chain(11L, 1L, "chain-x"), chain(12L, 2L, "chain-x")));

        CrossStreamMergeService.MergeResult result = service.mergeProject(72L);

        assertTrue(result.isEnabled());
        assertEquals(1, result.getMergedGroups());
        assertEquals(1, result.getHybridRowsWritten());
        assertEquals(1, result.getEvidenceEntriesAppended());

        ArgumentCaptor<Vulnerability> saved = ArgumentCaptor.forClass(Vulnerability.class);
        verify(vulnerabilityRepository, times(1)).save(saved.capture());
        Vulnerability primary = saved.getValue();
        assertEquals(Long.valueOf(1L), primary.getId());
        assertEquals(DiscoverySources.HYBRID, primary.getDiscoverySource());
        // 被合并行原样保留：save 只碰主行，行数不变
        assertEquals("LLM", llm.getDiscoverySource());

        try {
            JsonNode envelope = objectMapper.readTree(primary.getCallGraph());
            JsonNode entries = envelope.path("crossStreamMerge").path("entries");
            assertTrue(entries.isArray() && entries.size() == 1, "证据指针恰好并入 1 条");
            JsonNode entry = entries.get(0);
            assertEquals(2L, entry.path("vulnerabilityId").asLong());
            assertEquals("LLM", entry.path("discoverySource").asText());
            assertEquals("fp-2", entry.path("findingFingerprint").asText());
        } catch (Exception e) {
            throw new AssertionError("证据信封必须是可解析 JSON", e);
        }
    }

    @Test
    void mergeIsIdempotentRerunChangesNothing() {
        // INV-A6：第二轮（主行已 HYBRID、指针已在）重跑 → 零写入零追加
        Vulnerability sast = vuln(1L, "HYBRID", "src/User.java", "10", "login");
        sast.setCallGraph("{\"schemaVersion\":\"finding-evidence/v1\","
                + "\"crossStreamMerge\":{\"version\":1,\"entries\":[{\"vulnerabilityId\":2,"
                + "\"discoverySource\":\"LLM\",\"findingFingerprint\":\"fp-2\"}]}}");
        Vulnerability llm = vuln(2L, "LLM", "src/User.java", "10", "login");
        when(vulnerabilityRepository.findByProjectId(72L)).thenReturn(Arrays.asList(sast, llm));
        when(auditChainRepository.findByProjectIdOrderByIdAsc(72L))
                .thenReturn(Arrays.asList(chain(11L, 1L, "chain-x"), chain(12L, 2L, "chain-x")));

        CrossStreamMergeService.MergeResult second = service.mergeProject(72L);

        assertEquals(1, second.getMergedGroups());
        assertEquals(0, second.getHybridRowsWritten());
        assertEquals(0, second.getEvidenceEntriesAppended());
        verify(vulnerabilityRepository, never()).save(any(Vulnerability.class));
    }

    @Test
    void sameSinkDifferentChainStaysVariantOfWithoutMergeWrite() {
        // 同 sink 不同链 → VARIANT_OF：保留两行，不写 HYBRID、不写证据
        Vulnerability sast = vuln(1L, null, "src/User.java", "10", "login");
        Vulnerability llm = vuln(2L, "LLM", "src/User.java", "55", "login");
        when(vulnerabilityRepository.findByProjectId(72L)).thenReturn(Arrays.asList(sast, llm));
        when(auditChainRepository.findByProjectIdOrderByIdAsc(72L))
                .thenReturn(Arrays.asList(chain(11L, 1L, "chain-a"), chain(12L, 2L, "chain-b")));

        CrossStreamMergeService.MergeView view = service.computeMergeView(72L);
        CrossStreamMergeService.MergeResult result = service.mergeProject(72L);

        assertEquals(0, view.getMergedGroups().size());
        assertEquals(1, view.getVariantGroups().size());
        assertEquals(Long.valueOf(1L), view.getVariantGroups().get(0).getAnchorId());
        assertTrue(view.collapseMapping().isEmpty());
        assertEquals(0, result.getMergedGroups());
        verify(vulnerabilityRepository, never()).save(any(Vulnerability.class));
    }

    @Test
    void chainlessRowsFallbackToFingerPrintLocationMerge() {
        // 双方均无链：file+line+method 精确相等 → 合并（A1"无链按 file+line+sink 指纹合并"）
        Vulnerability sast = vuln(1L, null, "src/Order.php", "20", "pay");
        Vulnerability llm = vuln(5L, "LLM", "src/Order.php", "20", "pay");
        when(vulnerabilityRepository.findByProjectId(72L)).thenReturn(Arrays.asList(sast, llm));

        CrossStreamMergeService.MergeView view = service.computeMergeView(72L);

        assertEquals(1, view.getMergedGroups().size());
        assertEquals(Long.valueOf(1L), view.getMergedGroups().get(0).getPrimaryId());
        assertEquals(Collections.singletonList(5L), view.getMergedGroups().get(0).getSecondaryIds());
    }

    @Test
    void configFindingsWithoutMethodMergeByFileAndLine() {
        // TODO-159 真机盲区修复：配置类发现（无 method，如 yml 密钥）——同 file+line 双源
        // 直接合并（无链兜底）；同文件不同行是不同漏洞，不做变体分组
        Vulnerability sastLine11 = vuln(1L, null, "conf/app-druid.yml", "11", null);
        Vulnerability llmLine11 = vuln(2L, "LLM", "conf/app-druid.yml", "11", null);
        Vulnerability sastLine47 = vuln(3L, null, "conf/app-druid.yml", "47", null);
        Vulnerability llmLine47 = vuln(4L, "LLM", "conf/app-druid.yml", "47", null);
        when(vulnerabilityRepository.findByProjectId(72L))
                .thenReturn(Arrays.asList(sastLine11, llmLine11, sastLine47, llmLine47));

        CrossStreamMergeService.MergeView view = service.computeMergeView(72L);

        // 两个位置各自合并为 HYBRID（共 2 组），无 VARIANT_OF（不同行=不同漏洞）
        assertEquals(2, view.getMergedGroups().size());
        assertEquals(0, view.getVariantGroups().size());
        java.util.Set<Long> primaries = new java.util.HashSet<Long>();
        for (CrossStreamMergeService.MergedGroup group : view.getMergedGroups()) {
            primaries.add(group.getPrimaryId());
        }
        assertTrue(primaries.contains(1L));
        assertTrue(primaries.contains(3L));
    }

    @Test
    void chainlessDifferentLineStaysVariant() {
        // 无链且行号不同 → 不合并（保守：避免同方法不同位置误并）
        Vulnerability sast = vuln(1L, null, "src/Order.php", "20", "pay");
        Vulnerability llm = vuln(5L, "LLM", "src/Order.php", "88", "pay");
        when(vulnerabilityRepository.findByProjectId(72L)).thenReturn(Arrays.asList(sast, llm));

        CrossStreamMergeService.MergeView view = service.computeMergeView(72L);

        assertTrue(view.getMergedGroups().isEmpty());
        assertEquals(1, view.getVariantGroups().size());
    }

    @Test
    void disabledFlagSkipsWriteEntirely() {
        ReflectionTestUtils.setField(service, "enabled", false);
        Vulnerability sast = vuln(1L, null, "src/User.java", "10", "login");
        Vulnerability llm = vuln(2L, "LLM", "src/User.java", "10", "login");
        when(vulnerabilityRepository.findByProjectId(72L)).thenReturn(Arrays.asList(sast, llm));

        CrossStreamMergeService.MergeResult result = service.mergeProject(72L);

        assertFalse(result.isEnabled());
        assertEquals(0, result.getMergedGroups());
        verify(vulnerabilityRepository, never()).save(any(Vulnerability.class));
    }

    @Test
    void sameSourceRowsDoNotMerge() {
        // 同源（SAST/SAST）同 sink 同链：交给既有指纹去重体系，本服务不收敛
        Vulnerability a = vuln(1L, null, "src/A.java", "1", "m");
        Vulnerability b = vuln(2L, null, "src/A.java", "1", "m");
        when(vulnerabilityRepository.findByProjectId(72L)).thenReturn(Arrays.asList(a, b));
        when(auditChainRepository.findByProjectIdOrderByIdAsc(72L))
                .thenReturn(Arrays.asList(chain(11L, 1L, "chain-a"), chain(12L, 2L, "chain-a")));

        CrossStreamMergeService.MergeView view = service.computeMergeView(72L);

        assertTrue(view.isEmpty());
    }

    @Test
    void scaRowsAndIncompleteRowsAreExcluded() {
        Vulnerability sca = vuln(9L, null, "pom.xml", null, null);
        sca.setType("SCA");
        Vulnerability noMethod = vuln(10L, "LLM", "src/A.java", "1", null);
        when(vulnerabilityRepository.findByProjectId(72L)).thenReturn(Arrays.asList(sca, noMethod));

        CrossStreamMergeService.MergeView view = service.computeMergeView(72L);

        assertTrue(view.isEmpty());
        // bySource 统计也排除 SCA 行
        Map<String, Long> counts = service.countBySource(72L);
        assertEquals(Long.valueOf(1L), counts.get("LLM"));
        assertNull(counts.get("SAST"));
    }

    @Test
    void countBySourceResolvesBlankAsSast() {
        Vulnerability legacy = vuln(1L, "", "src/A.java", "1", "m");
        Vulnerability legacyNull = vuln(2L, null, "src/A.java", "2", "m");
        Vulnerability llm = vuln(3L, "LLM", "src/A.java", "3", "m");
        Vulnerability hybrid = vuln(4L, "HYBRID", "src/A.java", "4", "m");
        when(vulnerabilityRepository.findByProjectId(72L))
                .thenReturn(Arrays.asList(legacy, legacyNull, llm, hybrid));

        Map<String, Long> counts = service.countBySource(72L);

        assertEquals(Long.valueOf(2L), counts.get("SAST"));
        assertEquals(Long.valueOf(1L), counts.get("LLM"));
        assertEquals(Long.valueOf(1L), counts.get("HYBRID"));
    }

    @Test
    void mergeViewPrimaryPrefersSmallestSastThenReusesHybrid() {
        // LLM 行 id 更小也选 SAST 行为主行（证据锚点稳定）；已有 HYBRID 行则优先复用
        Vulnerability llmSmall = vuln(1L, "LLM", "src/B.java", "1", "m");
        Vulnerability sastBig = vuln(7L, null, "src/B.java", "1", "m");
        when(vulnerabilityRepository.findByProjectId(72L)).thenReturn(Arrays.asList(llmSmall, sastBig));
        when(auditChainRepository.findByProjectIdOrderByIdAsc(72L))
                .thenReturn(Arrays.asList(chain(11L, 1L, "chain-a"), chain(12L, 7L, "chain-a")));

        CrossStreamMergeService.MergeView view = service.computeMergeView(72L);
        assertEquals(Long.valueOf(7L), view.getMergedGroups().get(0).getPrimaryId());
    }

    // -------------------------------------------------------------- 契约锁（INV-A1）

    @Test
    void discoverySourceContractValuesOnlyGrowAndBlankMeansSast() {
        assertEquals(new java.util.LinkedHashSet<>(Arrays.asList("SAST", "LLM", "HYBRID")),
                DiscoverySources.knownValues());
        assertEquals("SAST", DiscoverySources.resolve(null));
        assertEquals("SAST", DiscoverySources.resolve(""));
        assertEquals("SAST", DiscoverySources.resolve("  "));
        assertEquals("SAST", DiscoverySources.resolve("sast"));
        assertEquals("LLM", DiscoverySources.resolve("llm"));
        assertEquals("HYBRID", DiscoverySources.resolve("hybrid"));
        assertTrue(DiscoverySources.isMergeOnly("HYBRID"));
        assertFalse(DiscoverySources.isMergeOnly("SAST"));
        // 未知值不吞：暴露给统计口径而非静默归 SAST
        assertEquals("FUTURE", DiscoverySources.resolve("future"));
        List<String> values = new ArrayList<>(DiscoverySources.knownValues());
        assertEquals(3, values.size());
        assertNotNull(values);
    }

    // ------------------------------------------------ A5/TODO-163 方向三：冲突队列

    @Test
    void stanceResolutionFollowsConclusionPolarityThenProofStatus() {
        Vulnerability concludedPositive = vuln(1L, "SAST", "a.java", "1", "m");
        concludedPositive.setAiAuditConclusion("存在漏洞！");
        assertEquals(CrossStreamMergeService.RowStance.POSITIVE, CrossStreamMergeService.stanceOf(concludedPositive));
        Vulnerability concludedNegative = vuln(2L, "LLM", "a.java", "1", "m");
        concludedNegative.setAiAuditConclusion("不是漏洞！");
        assertEquals(CrossStreamMergeService.RowStance.NEGATIVE, CrossStreamMergeService.stanceOf(concludedNegative));
        Vulnerability review = vuln(3L, "LLM", "a.java", "1", "m");
        review.setAiAuditConclusion("需要人工复核");
        assertEquals(CrossStreamMergeService.RowStance.UNSET, CrossStreamMergeService.stanceOf(review),
                "需人工复核不算否定（未定不构成冲突）");
        Vulnerability proofPositive = vuln(4L, "SAST", "a.java", "1", "m");
        proofPositive.setProofStatus("CANDIDATE");
        assertEquals(CrossStreamMergeService.RowStance.POSITIVE, CrossStreamMergeService.stanceOf(proofPositive));
        Vulnerability proofNegative = vuln(5L, "SAST", "a.java", "1", "m");
        proofNegative.setProofStatus("SANITIZED");
        assertEquals(CrossStreamMergeService.RowStance.NEGATIVE, CrossStreamMergeService.stanceOf(proofNegative));
        Vulnerability inconclusive = vuln(6L, "SAST", "a.java", "1", "m");
        inconclusive.setProofStatus("INCONCLUSIVE");
        assertEquals(CrossStreamMergeService.RowStance.UNSET, CrossStreamMergeService.stanceOf(inconclusive));
    }

    @Test
    void oppositeStancesAcrossSourcesFormConflictGroup() {
        // SAST 命中（报）+ LLM 行经互证复核否定（否）→ 同 sink 一报一否 = 冲突组
        Vulnerability sast = vuln(1L, null, "src/User.java", "10", "login");
        sast.setProofStatus("CANDIDATE");
        Vulnerability llm = vuln(2L, "LLM", "src/User.java", "10", "login");
        llm.setAiAuditConclusion("不是漏洞！属主校验存在");
        when(vulnerabilityRepository.findByProjectId(72L)).thenReturn(Arrays.asList(sast, llm));
        when(auditChainRepository.findByProjectIdOrderByIdAsc(72L))
                .thenReturn(Arrays.asList(chain(11L, 1L, "chain-x"), chain(12L, 2L, "chain-x")));

        CrossStreamMergeService.MergeView view = service.computeMergeView(72L);
        assertEquals(1, view.getConflictGroups().size(), "一报一否应检出冲突");
        CrossStreamMergeService.ConflictGroup conflict = view.getConflictGroups().get(0);
        assertEquals(Long.valueOf(1L), conflict.getAnchorId());
        assertEquals("POSITIVE", conflict.getStanceById().get(1L));
        assertEquals("NEGATIVE", conflict.getStanceById().get(2L));

        // 非冲突形态：双报（收敛）与一报一未定都不构成冲突
        Vulnerability sastAgreed = vuln(3L, null, "src/Other.java", "1", "m");
        sastAgreed.setProofStatus("PROVEN");
        Vulnerability agreed = vuln(4L, "LLM", "src/Other.java", "1", "m");
        agreed.setAiAuditConclusion("存在漏洞！");
        Vulnerability sastThird = vuln(5L, null, "src/Third.java", "1", "m");
        sastThird.setProofStatus("CANDIDATE");
        Vulnerability unsure = vuln(6L, "LLM", "src/Third.java", "1", "m");
        unsure.setAiAuditConclusion("需要人工复核");
        when(vulnerabilityRepository.findByProjectId(73L))
                .thenReturn(Arrays.asList(sastAgreed, agreed, sastThird, unsure));
        when(auditChainRepository.findByProjectIdOrderByIdAsc(73L))
                .thenReturn(Collections.<AuditChainEntity>emptyList());
        assertTrue(service.computeMergeView(73L).getConflictGroups().isEmpty(),
                "双报=收敛、报+未定=待定，均非冲突");
    }

    @Test
    void conflictGroupFreezesConclusionPropagationWithoutAlteringEitherRow() {
        // 冲突组：SAST 主行复核态 + LLM 行「存在漏洞」+ LLM 行否定——双轨传播必须冻结
        // （不自动确认），双方行原样保留（不自动否决），证据指针照常并入
        Vulnerability sast = vuln(1L, null, "src/User.java", "10", "login");
        sast.setProofStatus("CANDIDATE");
        sast.setAiAuditConclusion("需要人工复核");
        Vulnerability llm = vuln(2L, "LLM", "src/User.java", "10", "login");
        llm.setAiAuditConclusion("存在漏洞！");
        Vulnerability llmNegative = vuln(3L, "LLM", "src/User.java", "10", "login");
        llmNegative.setAiAuditConclusion("不是漏洞！复核否定");
        when(vulnerabilityRepository.findByProjectId(72L))
                .thenReturn(Arrays.asList(sast, llm, llmNegative));
        when(auditChainRepository.findByProjectIdOrderByIdAsc(72L))
                .thenReturn(Arrays.asList(chain(11L, 1L, "chain-x"), chain(12L, 2L, "chain-x"),
                        chain(13L, 3L, "chain-x")));

        CrossStreamMergeService.MergeResult result = service.mergeProject(72L);

        assertEquals(1, result.getConflictGroups());
        assertEquals("需要人工复核", sast.getAiAuditConclusion(),
                "冲突组主行结论不得被传播改写（不自动确认）");
        assertEquals("存在漏洞！", llm.getAiAuditConclusion(), "报方行原样保留");
        assertEquals("不是漏洞！复核否定", llmNegative.getAiAuditConclusion(), "否方行原样保留");
        // 证据信封照常并入（冲突只冻结结论裁决，不冻结证据合流）
        assertNotNull(sast.getCallGraph());
        assertTrue(sast.getCallGraph().contains("crossStreamMerge"));

        // 对照：非冲突组（复核态主行 + 唯一确认 LLM 行）传播照常
        Vulnerability sast2 = vuln(11L, null, "src/Ok.java", "1", "m");
        sast2.setAiAuditConclusion("需要人工复核");
        Vulnerability llm2 = vuln(12L, "LLM", "src/Ok.java", "1", "m");
        llm2.setAiAuditConclusion("存在漏洞！");
        when(vulnerabilityRepository.findByProjectId(74L)).thenReturn(Arrays.asList(sast2, llm2));
        when(auditChainRepository.findByProjectIdOrderByIdAsc(74L))
                .thenReturn(Collections.<AuditChainEntity>emptyList());
        service.mergeProject(74L);
        assertTrue(sast2.getAiAuditConclusion().contains("存在漏洞"),
                "非冲突组双轨传播照常（回归既有行为）");
    }

    @Test
    void conclusionPropagationRecordsSourceRowForReadSidePacketCarryOver() {
        // 结论从 LLM 行传播到 SAST 主行：来源行 id 记进 crossStreamMerge.conclusionSourceId——
        // 被合并行在列表里已折叠，读侧据此把来源行的请求包带到主行（结论与包同源同走）
        Vulnerability sast = vuln(11L, null, "src/Ok.java", "1", "m");
        sast.setAiAuditConclusion("需要人工复核");
        Vulnerability llm = vuln(12L, "LLM", "src/Ok.java", "1", "m");
        llm.setAiAuditConclusion("存在漏洞！");
        when(vulnerabilityRepository.findByProjectId(74L)).thenReturn(Arrays.asList(sast, llm));
        when(auditChainRepository.findByProjectIdOrderByIdAsc(74L))
                .thenReturn(Collections.<AuditChainEntity>emptyList());

        CrossStreamMergeService.MergeResult result = service.mergeProject(74L);

        assertEquals(1, result.getEvidenceEntriesAppended());
        try {
            JsonNode merge = objectMapper.readTree(sast.getCallGraph()).path("crossStreamMerge");
            assertEquals(12L, merge.path("conclusionSourceId").asLong(), "结论来源行须随结论一并记下");
            assertEquals(1, merge.path("entries").size());
        } catch (Exception e) {
            throw new AssertionError("证据信封必须是可解析 JSON", e);
        }

        // 重跑：主行已是确认态 → 无传播、无改写，既有来源标记保留（INV-A6 幂等）
        CrossStreamMergeService.MergeResult rerun = service.mergeProject(74L);
        assertEquals(0, rerun.getEvidenceEntriesAppended());
        try {
            assertEquals(12L, objectMapper.readTree(sast.getCallGraph())
                    .path("crossStreamMerge").path("conclusionSourceId").asLong());
        } catch (Exception e) {
            throw new AssertionError("证据信封必须是可解析 JSON", e);
        }
    }

    @Test
    void propagationWithoutMissingEntriesStillRecordsConclusionSource() {
        // 指针已在、仅结论待传播（上一轮来源行结论为空，本轮已确认）：无新增条目也要写来源标记
        Vulnerability sast = vuln(11L, "HYBRID", "src/Ok.java", "1", "m");
        sast.setAiAuditConclusion("需要人工复核");
        sast.setCallGraph("{\"schemaVersion\":\"finding-evidence/v1\",\"crossStreamMerge\":{\"version\":1,"
                + "\"entries\":[{\"vulnerabilityId\":12,\"discoverySource\":\"LLM\"}]}}");
        Vulnerability llm = vuln(12L, "LLM", "src/Ok.java", "1", "m");
        llm.setAiAuditConclusion("存在漏洞！");
        when(vulnerabilityRepository.findByProjectId(74L)).thenReturn(Arrays.asList(sast, llm));
        when(auditChainRepository.findByProjectIdOrderByIdAsc(74L))
                .thenReturn(Collections.<AuditChainEntity>emptyList());

        CrossStreamMergeService.MergeResult result = service.mergeProject(74L);

        assertEquals(0, result.getEvidenceEntriesAppended(), "指针已在，不重复追加");
        assertTrue(sast.getAiAuditConclusion().contains("存在漏洞"));
        try {
            JsonNode merge = objectMapper.readTree(sast.getCallGraph()).path("crossStreamMerge");
            assertEquals(12L, merge.path("conclusionSourceId").asLong());
            assertEquals(1, merge.path("entries").size(), "既有指针原样保留");
        } catch (Exception e) {
            throw new AssertionError("证据信封必须是可解析 JSON", e);
        }
    }
}
