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
}
