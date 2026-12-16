package com.codeaudit.code_audit_backend.analysis.chain;

import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChainEdge;
import com.codeaudit.code_audit_backend.analysis.chain.model.ChainEdgeKind;
import com.codeaudit.code_audit_backend.analysis.chain.model.ChainSource;
import com.codeaudit.code_audit_backend.analysis.chain.model.ChainVerdict;
import com.codeaudit.code_audit_backend.analysis.chain.model.CoverageNote;
import com.codeaudit.code_audit_backend.analysis.chain.model.EdgeOrigin;
import com.codeaudit.code_audit_backend.analysis.chain.model.EvidenceRef;
import com.codeaudit.code_audit_backend.analysis.chain.model.MethodRef;
import com.codeaudit.code_audit_backend.analysis.chain.store.AuditChainStoreService;
import com.codeaudit.code_audit_backend.model.AuditChainEdgeEntity;
import com.codeaudit.code_audit_backend.model.AuditChainEntity;
import com.codeaudit.code_audit_backend.model.AuditChainVerdictEntity;
import com.codeaudit.code_audit_backend.repository.AuditChainEdgeRepository;
import com.codeaudit.code_audit_backend.repository.AuditChainRepository;
import com.codeaudit.code_audit_backend.repository.AuditChainVerdictRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * S1/TODO-069 PR-2：AuditChainStoreService 幂等 upsert、证据更全者胜、
 * REFUTED 判定校验、读回组装与空输入零写入（存量兼容）。
 */
@ExtendWith(MockitoExtension.class)
class AuditChainStoreServiceTest {

    @Mock
    private AuditChainRepository chainRepository;
    @Mock
    private AuditChainEdgeRepository edgeRepository;
    @Mock
    private AuditChainVerdictRepository verdictRepository;
    @Mock
    private org.springframework.jdbc.core.JdbcTemplate jdbcTemplate;

    private AuditChainStoreService service;

    @BeforeEach
    void setUp() {
        service = new AuditChainStoreService(chainRepository, edgeRepository,
                verdictRepository, new ObjectMapper(), jdbcTemplate);
    }

    private static AuditChain chain(boolean withEvidence) {
        MethodRef a = MethodRef.builder().file("src/A.java").method("a").build();
        MethodRef b = MethodRef.builder().file("src/B.java").method("b").build();
        AuditChainEdge edge = AuditChainEdge.builder()
                .from(a).to(b)
                .kind(ChainEdgeKind.STATIC_CALL)
                .origin(EdgeOrigin.SAST_SEEDED)
                .evidence(withEvidence ? EvidenceRef.builder()
                        .file("src/A.java").lineStart(10).lineEnd(12).build() : null)
                .build();
        return AuditChain.builder()
                .chainId(ChainNormalizer.chainId(b, Arrays.asList(a, b)))
                .sink(b)
                .ruleKey("r-1").ruleVersion("v-1")
                .edges(Collections.singletonList(edge))
                .coverage(CoverageNote.builder().status(CoverageNote.Status.COMPLETE).build())
                .source(ChainSource.SAST)
                .build();
    }

    private void stubBatchSaveAssignsId() {
        when(chainRepository.saveAll(anyList())).thenAnswer(inv -> {
            @SuppressWarnings("unchecked")
            Iterable<AuditChainEntity> entities = (Iterable<AuditChainEntity>) inv.getArgument(0);
            for (AuditChainEntity entity : entities) {
                if (entity.getId() == null) {
                    entity.setId(11L);
                }
            }
            return new java.util.ArrayList<AuditChainEntity>() {
                {
                    for (AuditChainEntity entity : entities) {
                        add(entity);
                    }
                }
            };
        });
    }

    @Test
    void 新链落库_主表与边表齐写() {
        stubBatchSaveAssignsId();
        when(chainRepository.findByFindingEvidenceIdAndChainIdIn(anyLong(), anyList()))
                .thenReturn(Collections.<AuditChainEntity>emptyList());

        List<AuditChainEntity> stored = service.storeChains(7L, 99L, 1000L,
                Collections.singletonList(chain(false)));

        assertEquals(1, stored.size());
        assertEquals(11L, stored.get(0).getId());
        assertEquals("SAST", stored.get(0).getSource());
        assertEquals("src/b.java#b", stored.get(0).getSinkRef());
        // TODO-153/PR-A：terminalKey 持久化（模型缺失时自愈回填）
        assertEquals("src/b.java#b", stored.get(0).getTerminalKey());
        // P2：边经 JDBC 真批量插入（链 id / seq / from_ref 等九列一行）
        org.mockito.ArgumentCaptor<List<Object[]>> batchCaptor =
                org.mockito.ArgumentCaptor.forClass((Class) List.class);
        verify(jdbcTemplate).batchUpdate(
                org.mockito.ArgumentMatchers.eq(AuditChainStoreService.EDGE_INSERT_SQL),
                batchCaptor.capture());
        List<Object[]> rows = batchCaptor.getValue();
        assertEquals(1, rows.size());
        assertEquals(11L, rows.get(0)[0]);
        assertEquals(0, rows.get(0)[1]);
    }

    @Test
    void 幂等upsert_同链重存不重写等证据边() {
        AuditChainEntity existing = new AuditChainEntity();
        existing.setId(11L);
        existing.setChainId(chain(false).getChainId());
        when(chainRepository.findByFindingEvidenceIdAndChainIdIn(anyLong(), anyList()))
                .thenReturn(Collections.singletonList(existing));
        when(chainRepository.saveAll(anyList())).thenAnswer(inv -> inv.getArgument(0));
        when(edgeRepository.findByChainEntityIdIn(anyList()))
                .thenReturn(Collections.<AuditChainEdgeEntity>emptyList());

        service.storeChains(7L, 99L, 1000L, Collections.singletonList(chain(false)));

        verify(edgeRepository, never()).deleteByChainEntityIdIn(anyList());
        verify(jdbcTemplate, org.mockito.Mockito.never())
                .batchUpdate(anyString(), anyList());
    }

    @Test
    void 冲突取证据更全者_新边带证据则重写() {
        AuditChainEntity existing = new AuditChainEntity();
        existing.setId(11L);
        existing.setChainId(chain(true).getChainId());
        when(chainRepository.findByFindingEvidenceIdAndChainIdIn(anyLong(), anyList()))
                .thenReturn(Collections.singletonList(existing));
        when(chainRepository.saveAll(anyList())).thenAnswer(inv -> inv.getArgument(0));
        when(edgeRepository.findByChainEntityIdIn(anyList()))
                .thenReturn(Collections.<AuditChainEdgeEntity>emptyList());

        service.storeChains(7L, 99L, 1000L, Collections.singletonList(chain(true)));

        verify(edgeRepository).deleteByChainEntityIdIn(Collections.singletonList(11L));
        verify(jdbcTemplate).batchUpdate(
                org.mockito.ArgumentMatchers.eq(AuditChainStoreService.EDGE_INSERT_SQL), anyList());
    }

    @Test
    void 空输入零写入_存量兼容() {
        assertTrue(service.storeChains(7L, 99L, 1000L, null).isEmpty());
        assertTrue(service.storeChains(7L, 99L, 1000L,
                Collections.<AuditChain>emptyList()).isEmpty());
        verifyNoInteractions(chainRepository, edgeRepository);
    }

    @Test
    void REFUTED判定必须带原因与证据() {
        ChainVerdict noReason = ChainVerdict.builder()
                .chainId("c").verdict(ChainVerdict.Verdict.REFUTED)
                .evidenceRefs(Collections.singletonList(EvidenceRef.builder().file("f").build()))
                .build();
        assertThrows(IllegalArgumentException.class,
                () -> service.attachVerdict(11L, noReason));

        ChainVerdict noEvidence = ChainVerdict.builder()
                .chainId("c").verdict(ChainVerdict.Verdict.REFUTED)
                .refuteReason(ChainVerdict.RefuteReason.SANITIZER_ON_ALL_PATHS)
                .build();
        assertThrows(IllegalArgumentException.class,
                () -> service.attachVerdict(11L, noEvidence));

        ChainVerdict valid = ChainVerdict.builder()
                .chainId("c").verdict(ChainVerdict.Verdict.REFUTED)
                .refuteReason(ChainVerdict.RefuteReason.SANITIZER_ON_ALL_PATHS)
                .evidenceRefs(Collections.singletonList(EvidenceRef.builder()
                        .file("src/A.java").lineStart(3).lineEnd(3).build()))
                .note("每条路径均有 escapeHtml")
                .model("test-model")
                .build();
        when(verdictRepository.save(any(AuditChainVerdictEntity.class)))
                .thenAnswer(inv -> inv.getArgument(0));
        AuditChainVerdictEntity saved = service.attachVerdict(11L, valid);
        assertEquals("REFUTED", saved.getVerdict());
        assertEquals("SANITIZER_ON_ALL_PATHS", saved.getRefuteReason());
        assertTrue(saved.getEvidenceRefsJson().contains("src/A.java"));
    }

    @Test
    void 读回组装_模型字段经JSON往返还原() {
        AuditChainEntity entity = new AuditChainEntity();
        entity.setId(11L);
        entity.setChainId("chain-x");
        entity.setTerminalKey("com.foo.B.b()V");
        entity.setSinkFile("src/B.java");
        entity.setSinkMethod("b");
        entity.setSinkLine(9);
        entity.setRuleKey("r-1");
        entity.setRuleVersion("v-1");
        entity.setEntryType("HTTP_ROUTE");
        entity.setEntryRef("/api/x");
        entity.setEqClassKey("eq-1");
        entity.setCoverageJson("{\"status\":\"BOUNDED\",\"boundKind\":\"DEPTH\",\"boundValue\":12,"
                + "\"reason\":\"\\u8d85\\u6df1\\u622a\\u65ad\"}");
        entity.setSource("SAST");

        AuditChainEdgeEntity edge = new AuditChainEdgeEntity();
        edge.setChainEntityId(11L);
        edge.setSeq(0);
        edge.setFromRef("src/a.java#a");
        edge.setToRef("src/b.java#b");
        edge.setFromJson("{\"file\":\"src/A.java\",\"method\":\"a\"}");
        edge.setToJson("{\"file\":\"src/B.java\",\"method\":\"b\"}");
        edge.setKind("STATIC_CALL");
        edge.setOrigin("SAST_SEEDED");
        edge.setEvidenceJson("{\"file\":\"src/A.java\",\"lineStart\":10}");

        when(chainRepository.findByVulnerabilityIdOrderByIdAsc(99L))
                .thenReturn(Collections.singletonList(entity));
        when(edgeRepository.findByChainEntityIdOrderBySeqAsc(11L))
                .thenReturn(Collections.singletonList(edge));

        List<AuditChain> models = service.findByVulnerabilityId(99L);

        assertEquals(1, models.size());
        AuditChain model = models.get(0);
        assertEquals("chain-x", model.getChainId());
        // TODO-153/PR-A：terminalKey 往返还原
        assertEquals("com.foo.B.b()V", model.getTerminalKey());
        assertEquals("src/B.java", model.getSink().getFile());
        assertEquals(1, model.getEdges().size());
        assertEquals("src/A.java", model.getEdges().get(0).getFrom().getFile());
        assertEquals(ChainEdgeKind.STATIC_CALL, model.getEdges().get(0).getKind());
        assertEquals(CoverageNote.Status.BOUNDED, model.getCoverage().getStatus());
        assertEquals(Integer.valueOf(12), model.getCoverage().getBoundValue());
        assertEquals(ChainSource.SAST, model.getSource());
    }

    @Test
    void 坏JSON降级不抛_回退到键直通() {
        AuditChainEntity entity = new AuditChainEntity();
        entity.setId(11L);
        entity.setChainId("chain-y");
        entity.setCoverageJson("not-json");
        AuditChainEdgeEntity edge = new AuditChainEdgeEntity();
        edge.setChainEntityId(11L);
        edge.setSeq(0);
        edge.setFromJson("not-json");
        edge.setToJson(null);
        edge.setFromRef("com.foo.A.a()V");
        edge.setToRef("com.foo.B.b()V");

        when(chainRepository.findByVulnerabilityIdOrderByIdAsc(99L))
                .thenReturn(Collections.singletonList(entity));
        when(edgeRepository.findByChainEntityIdOrderBySeqAsc(11L))
                .thenReturn(Collections.singletonList(edge));

        List<AuditChain> models = service.findByVulnerabilityId(99L);
        assertEquals("com.foo.A.a()V", models.get(0).getEdges().get(0).getFrom().getMethod());
        assertEquals("com.foo.B.b()V", models.get(0).getEdges().get(0).getTo().getMethod());
    }

    @Test
    void storeFromSnapshots_适配后落库() {
        stubBatchSaveAssignsId();
        when(chainRepository.findByFindingEvidenceIdAndChainIdIn(anyLong(), anyList()))
                .thenReturn(Collections.<AuditChainEntity>emptyList());

        java.util.Map<String, Object> snapshot = new java.util.LinkedHashMap<String, Object>();
        snapshot.put("nodes", Arrays.asList("com.foo.A.a()V", "com.foo.B.b()V"));

        List<AuditChainEntity> stored = service.storeFromSnapshots(7L, 99L, 1000L,
                Collections.singletonList(snapshot),
                MethodRef.builder().file("src/B.java").method("b").build(), "r-1", "v-1");
        // P2：边改走 JDBC 批量


        assertEquals(1, stored.size());
        verify(jdbcTemplate).batchUpdate(
                org.mockito.ArgumentMatchers.eq(AuditChainStoreService.EDGE_INSERT_SQL), anyList());
    }

    @Test
    void attachVerdictByChainId_漏洞视角定位_未找到返回null() {
        AuditChainEntity entity = new AuditChainEntity();
        entity.setId(11L);
        entity.setChainId("chain-x");
        when(chainRepository.findByVulnerabilityIdAndChainId(99L, "chain-x"))
                .thenReturn(Optional.of(entity));
        when(verdictRepository.save(any(AuditChainVerdictEntity.class)))
                .thenAnswer(inv -> inv.getArgument(0));

        ChainVerdict verdict = ChainVerdict.builder()
                .verdict(ChainVerdict.Verdict.CONFIRMED)
                .note("确认可达")
                .model("test-model")
                .build();
        AuditChainVerdictEntity saved = service.attachVerdictByChainId(99L, "chain-x", verdict);
        assertEquals(Long.valueOf(11L), saved.getChainEntityId());
        assertEquals("chain-x", saved.getChainId());
        assertEquals("CONFIRMED", saved.getVerdict());

        // 链不存在：null 不抛（调用方按需标记）
        when(chainRepository.findByVulnerabilityIdAndChainId(99L, "missing"))
                .thenReturn(Optional.empty());
        when(chainRepository.findByChainIdOrderByIdAsc("missing"))
                .thenReturn(Collections.<AuditChainEntity>emptyList());
        org.junit.jupiter.api.Assertions.assertNull(
                service.attachVerdictByChainId(99L, "missing", verdict));
    }

    @Test
    void verdictSummary_每链取最新判定计数() {
        AuditChainEntity c1 = new AuditChainEntity();
        c1.setId(11L);
        c1.setChainId("c1");
        AuditChainEntity c2 = new AuditChainEntity();
        c2.setId(12L);
        c2.setChainId("c2");
        AuditChainEntity c3 = new AuditChainEntity();
        c3.setId(13L);
        c3.setChainId("c3");
        when(chainRepository.findByVulnerabilityIdOrderByIdAsc(99L))
                .thenReturn(Arrays.asList(c1, c2, c3));

        AuditChainVerdictEntity v1a = new AuditChainVerdictEntity();
        v1a.setVerdict("INCONCLUSIVE");
        AuditChainVerdictEntity v1b = new AuditChainVerdictEntity();
        v1b.setVerdict("CONFIRMED"); // c1 最新
        when(verdictRepository.findByChainIdOrderByIdAsc("c1"))
                .thenReturn(Arrays.asList(v1a, v1b));
        AuditChainVerdictEntity v2 = new AuditChainVerdictEntity();
        v2.setVerdict("REFUTED");
        when(verdictRepository.findByChainIdOrderByIdAsc("c2"))
                .thenReturn(Collections.singletonList(v2));
        when(verdictRepository.findByChainIdOrderByIdAsc("c3"))
                .thenReturn(Collections.<AuditChainVerdictEntity>emptyList()); // c3 未处置

        java.util.Map<String, Integer> summary = service.verdictSummary(99L);
        assertEquals(Integer.valueOf(3), summary.get("total"));
        assertEquals(Integer.valueOf(1), summary.get("CONFIRMED"));
        assertEquals(Integer.valueOf(1), summary.get("REFUTED"));
        assertEquals(Integer.valueOf(0), summary.get("INCONCLUSIVE"));
        assertEquals(Integer.valueOf(1), summary.get("undisposed"));
        // 汇总与链列表同口径：按链身份查判定，不再按链行 id 查
        verify(verdictRepository, never()).findByChainEntityIdOrderByIdAsc(anyLong());
    }

    @Test
    void verdictSummary_判定挂在同chainId的另一条链行上时也算数() {
        // 本漏洞的链行自己没有判定；同 chainId 的另一条链行（如项目级链行）上有「已否决」
        AuditChainEntity ownRow = new AuditChainEntity();
        ownRow.setId(21L);
        ownRow.setChainId("shared-chain");
        when(chainRepository.findByVulnerabilityIdOrderByIdAsc(77L))
                .thenReturn(Collections.singletonList(ownRow));
        AuditChainVerdictEntity onOtherRow = new AuditChainVerdictEntity();
        onOtherRow.setChainId("shared-chain");
        onOtherRow.setVerdict("REFUTED");
        when(verdictRepository.findByChainIdOrderByIdAsc("shared-chain"))
                .thenReturn(Collections.singletonList(onOtherRow));

        java.util.Map<String, Integer> summary = service.verdictSummary(77L);
        assertEquals(Integer.valueOf(1), summary.get("total"));
        assertEquals(Integer.valueOf(1), summary.get("REFUTED"));
        assertEquals(Integer.valueOf(0), summary.get("undisposed"));
    }

    @Test
    void verdictSummary_没有链身份的存量链行退回按链行id查() {
        AuditChainEntity legacy = new AuditChainEntity();
        legacy.setId(31L);
        legacy.setChainId("  ");
        when(chainRepository.findByVulnerabilityIdOrderByIdAsc(88L))
                .thenReturn(Collections.singletonList(legacy));
        AuditChainVerdictEntity v = new AuditChainVerdictEntity();
        v.setVerdict("INCONCLUSIVE");
        when(verdictRepository.findByChainEntityIdOrderByIdAsc(31L))
                .thenReturn(Collections.singletonList(v));

        java.util.Map<String, Integer> summary = service.verdictSummary(88L);
        assertEquals(Integer.valueOf(1), summary.get("INCONCLUSIVE"));
        assertEquals(Integer.valueOf(0), summary.get("undisposed"));
    }

    // ------------------------------------------------------------------
    // TODO-250 Tier B：等价类成员继承（inheritWithinEqClass）
    // ------------------------------------------------------------------

    private static AuditChainEntity chainRow(Long id, String chainId, String eqClassKey) {
        AuditChainEntity entity = new AuditChainEntity();
        entity.setId(id);
        entity.setChainId(chainId);
        entity.setEqClassKey(eqClassKey);
        return entity;
    }

    /** 合规 REFUTED 判定实体（KD4：原因 + 至少一条 file:line 证据）。 */
    private static AuditChainVerdictEntity refutedVerdict(String chainId) {
        AuditChainVerdictEntity entity = new AuditChainVerdictEntity();
        entity.setChainId(chainId);
        entity.setVerdict("REFUTED");
        entity.setRefuteReason("SANITIZER_ON_ALL_PATHS");
        entity.setEvidenceRefsJson("[{\"file\":\"src/A.java\",\"lineStart\":10,\"lineEnd\":12}]");
        entity.setNote("每条路径均有 escapeHtml");
        entity.setModel("rep-model");
        return entity;
    }

    @Test
    void 等价类继承_有判定代表时未判定成员补写继承判定() {
        // 同 eqClassKey 三成员：代表已否决，一成员未判定，一成员已存疑（不重复继承）
        AuditChainEntity rep = chainRow(41L, "chain-rep", "eq-1");
        AuditChainEntity pending = chainRow(42L, "chain-pending", "eq-1");
        AuditChainEntity judged = chainRow(43L, "chain-judged", "eq-1");
        when(chainRepository.findByVulnerabilityIdOrderByIdAsc(501L))
                .thenReturn(Arrays.asList(rep, pending, judged));
        when(verdictRepository.findByChainIdOrderByIdAsc("chain-rep"))
                .thenReturn(Collections.singletonList(refutedVerdict("chain-rep")));
        when(verdictRepository.findByChainIdOrderByIdAsc("chain-pending"))
                .thenReturn(Collections.<AuditChainVerdictEntity>emptyList());
        AuditChainVerdictEntity judgedVerdict = new AuditChainVerdictEntity();
        judgedVerdict.setChainId("chain-judged");
        judgedVerdict.setVerdict("INCONCLUSIVE");
        when(verdictRepository.findByChainIdOrderByIdAsc("chain-judged"))
                .thenReturn(Collections.singletonList(judgedVerdict));
        when(verdictRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));

        int inherited = service.inheritWithinEqClass(501L, "m1");

        assertEquals(1, inherited);
        org.mockito.ArgumentCaptor<AuditChainVerdictEntity> captor =
                org.mockito.ArgumentCaptor.forClass(AuditChainVerdictEntity.class);
        verify(verdictRepository).save(captor.capture());
        AuditChainVerdictEntity saved = captor.getValue();
        assertEquals(42L, saved.getChainEntityId());
        assertEquals("chain-pending", saved.getChainId());
        assertEquals("REFUTED", saved.getVerdict());
        assertEquals("SANITIZER_ON_ALL_PATHS", saved.getRefuteReason());
        assertEquals(Boolean.TRUE, saved.getVerdictInherited());
        assertEquals("chain-rep", saved.getRepresentativeOf());
        assertEquals("m1", saved.getModel());
        assertTrue(saved.getNote().contains("等价类继承自 chain-rep"));
        assertTrue(saved.getNote().contains("每条路径均有 escapeHtml"));
        // 代表的证据原样复制（KD4 对继承判定同等生效）
        assertTrue(saved.getEvidenceRefsJson().contains("src/A.java"));
    }

    @Test
    void 等价类继承_组内无判定代表或无待继承成员时零写入() {
        // eq-a 全员未判定（无代表）；eq-b 全员已判定（无 pending）；无 key 链各自成类
        AuditChainEntity a1 = chainRow(51L, "a1", "eq-a");
        AuditChainEntity a2 = chainRow(52L, "a2", "eq-a");
        AuditChainEntity b1 = chainRow(53L, "b1", "eq-b");
        AuditChainEntity noKey = chainRow(54L, "no-key", " ");
        when(chainRepository.findByVulnerabilityIdOrderByIdAsc(502L))
                .thenReturn(Arrays.asList(a1, a2, b1, noKey));
        when(verdictRepository.findByChainIdOrderByIdAsc(anyString()))
                .thenReturn(Collections.<AuditChainVerdictEntity>emptyList());
        when(verdictRepository.findByChainIdOrderByIdAsc("b1"))
                .thenReturn(Collections.singletonList(refutedVerdict("b1")));

        assertEquals(0, service.inheritWithinEqClass(502L, "m1"));
        verify(verdictRepository, never()).save(any());
    }

    @Test
    void 等价类继承_成员已有判定不重复继承_重跑幂等() {
        AuditChainEntity rep = chainRow(61L, "chain-rep2", "eq-c");
        AuditChainEntity member = chainRow(62L, "chain-member", "eq-c");
        when(chainRepository.findByVulnerabilityIdOrderByIdAsc(503L))
                .thenReturn(Arrays.asList(rep, member));
        when(verdictRepository.findByChainIdOrderByIdAsc(anyString()))
                .thenReturn(Collections.singletonList(refutedVerdict("chain-rep2")));

        assertEquals(0, service.inheritWithinEqClass(503L, "m1"));
        verify(verdictRepository, never()).save(any());
    }

    @Test
    void 等价类继承_代表REFUTED缺证据KD4拒绝时该成员跳过不中断() {
        // 两组：eq-d 代表不合规（缺证据），eq-e 代表合规——eq-d 成员跳过、eq-e 正常继承
        AuditChainEntity badRep = chainRow(71L, "bad-rep", "eq-d");
        AuditChainEntity badPending = chainRow(72L, "bad-pending", "eq-d");
        AuditChainEntity goodRep = chainRow(73L, "good-rep", "eq-e");
        AuditChainEntity goodPending = chainRow(74L, "good-pending", "eq-e");
        when(chainRepository.findByVulnerabilityIdOrderByIdAsc(504L))
                .thenReturn(Arrays.asList(badRep, badPending, goodRep, goodPending));
        AuditChainVerdictEntity noEvidence = refutedVerdict("bad-rep");
        noEvidence.setEvidenceRefsJson(null);
        when(verdictRepository.findByChainIdOrderByIdAsc("bad-rep"))
                .thenReturn(Collections.singletonList(noEvidence));
        when(verdictRepository.findByChainIdOrderByIdAsc("bad-pending"))
                .thenReturn(Collections.<AuditChainVerdictEntity>emptyList());
        when(verdictRepository.findByChainIdOrderByIdAsc("good-rep"))
                .thenReturn(Collections.singletonList(refutedVerdict("good-rep")));
        when(verdictRepository.findByChainIdOrderByIdAsc("good-pending"))
                .thenReturn(Collections.<AuditChainVerdictEntity>emptyList());
        when(verdictRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));

        assertEquals(1, service.inheritWithinEqClass(504L, "m1"));
        org.mockito.ArgumentCaptor<AuditChainVerdictEntity> captor =
                org.mockito.ArgumentCaptor.forClass(AuditChainVerdictEntity.class);
        verify(verdictRepository).save(captor.capture());
        assertEquals("good-pending", captor.getValue().getChainId());
    }

    @Test
    void 等价类继承_无漏洞或无链零写入() {
        assertEquals(0, service.inheritWithinEqClass(null, "m1"));
        when(chainRepository.findByVulnerabilityIdOrderByIdAsc(505L))
                .thenReturn(Collections.<AuditChainEntity>emptyList());
        assertEquals(0, service.inheritWithinEqClass(505L, "m1"));
        verify(verdictRepository, never()).save(any());
    }

    // ------------------------------------------------------------------
    // TODO-250 Tier A：全局证据继承（inheritGlobalRefutation）
    // ------------------------------------------------------------------

    @Test
    void 全局证据继承_未判定链补写REFUTED_已判定链不动() {
        AuditChainEntity pending1 = chainRow(81L, "g-pending-1", null);
        AuditChainEntity pending2 = chainRow(82L, "g-pending-2", null);
        AuditChainEntity judged = chainRow(83L, "g-judged", null);
        when(chainRepository.findByVulnerabilityIdOrderByIdAsc(601L))
                .thenReturn(Arrays.asList(pending1, pending2, judged));
        when(verdictRepository.findByChainIdOrderByIdAsc("g-pending-1"))
                .thenReturn(Collections.<AuditChainVerdictEntity>emptyList());
        when(verdictRepository.findByChainIdOrderByIdAsc("g-pending-2"))
                .thenReturn(Collections.<AuditChainVerdictEntity>emptyList());
        when(verdictRepository.findByChainIdOrderByIdAsc("g-judged"))
                .thenReturn(Collections.singletonList(refutedVerdict("g-judged")));
        when(verdictRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));

        int inherited = service.inheritGlobalRefutation(601L,
                Arrays.asList("全库无 Zip 解压 API", "sink 参数无外部赋值点"),
                "服务端复验通过 · 共 2 条断言", "m2");

        assertEquals(2, inherited);
        org.mockito.ArgumentCaptor<AuditChainVerdictEntity> captor =
                org.mockito.ArgumentCaptor.forClass(AuditChainVerdictEntity.class);
        verify(verdictRepository, org.mockito.Mockito.times(2)).save(captor.capture());
        for (AuditChainVerdictEntity saved : captor.getAllValues()) {
            assertEquals("REFUTED", saved.getVerdict());
            assertEquals("OTHER", saved.getRefuteReason());
            assertEquals(Boolean.TRUE, saved.getVerdictInherited());
            assertEquals("m2", saved.getModel());
            assertTrue(saved.getNote().startsWith("全局证据继承："));
            assertTrue(saved.getNote().contains("全库无 Zip 解压 API"));
            assertTrue(saved.getNote().contains("服务端复验通过 · 共 2 条断言"));
            // KD4：证据引用 = 复验产物占位（行号空，读取侧只显文件名）
            assertTrue(saved.getEvidenceRefsJson().contains("\"file\":\"<closure-verify>\""));
        }
        // 已判定链不重复写落（幂等）
        org.mockito.Mockito.verify(verdictRepository, org.mockito.Mockito.times(2)).save(any());
    }

    @Test
    void 全局证据继承_空断言或无链零写入() {
        assertEquals(0, service.inheritGlobalRefutation(null,
                Collections.singletonList("c"), null, "m2"));
        assertEquals(0, service.inheritGlobalRefutation(602L,
                Collections.<String>emptyList(), null, "m2"));
        when(chainRepository.findByVulnerabilityIdOrderByIdAsc(603L))
                .thenReturn(Collections.<AuditChainEntity>emptyList());
        assertEquals(0, service.inheritGlobalRefutation(603L,
                Collections.singletonList("c"), null, "m2"));
        verify(verdictRepository, never()).save(any());
    }

    // ------------------------------------------------------------------
    // TODO-250 Tier C：无判定链清单（undisposedChainIds）
    // ------------------------------------------------------------------

    @Test
    void 无判定链清单_只含无判定链且去重() {
        AuditChainEntity a = chainRow(91L, "u-a", null);
        AuditChainEntity b = chainRow(92L, "u-b", null);
        AuditChainEntity dup = chainRow(93L, "u-a", null); // 同 chainId 重复链行
        AuditChainEntity judged = chainRow(94L, "u-judged", null);
        when(chainRepository.findByVulnerabilityIdOrderByIdAsc(701L))
                .thenReturn(Arrays.asList(a, b, dup, judged));
        when(verdictRepository.findByChainIdOrderByIdAsc("u-a"))
                .thenReturn(Collections.<AuditChainVerdictEntity>emptyList());
        when(verdictRepository.findByChainIdOrderByIdAsc("u-b"))
                .thenReturn(Collections.<AuditChainVerdictEntity>emptyList());
        when(verdictRepository.findByChainIdOrderByIdAsc("u-judged"))
                .thenReturn(Collections.singletonList(refutedVerdict("u-judged")));

        java.util.List<String> result = service.undisposedChainIds(701L);

        assertEquals(Arrays.asList("u-a", "u-b"), result);
    }

    @Test
    void 无判定链清单_null或无链空集合() {
        assertTrue(service.undisposedChainIds(null).isEmpty());
        when(chainRepository.findByVulnerabilityIdOrderByIdAsc(702L))
                .thenReturn(Collections.<AuditChainEntity>emptyList());
        assertTrue(service.undisposedChainIds(702L).isEmpty());
    }
}
