package com.codeaudit.code_audit_backend.analysis.chain;

import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChainEdge;
import com.codeaudit.code_audit_backend.analysis.chain.model.ChainEdgeKind;
import com.codeaudit.code_audit_backend.analysis.chain.model.ChainSource;
import com.codeaudit.code_audit_backend.analysis.chain.model.ChainVerdict;
import com.codeaudit.code_audit_backend.analysis.chain.model.EdgeOrigin;
import com.codeaudit.code_audit_backend.analysis.chain.model.EvidenceRef;
import com.codeaudit.code_audit_backend.analysis.chain.model.MethodRef;
import com.codeaudit.code_audit_backend.model.AuditChainVerdictEntity;
import com.codeaudit.code_audit_backend.analysis.chain.store.AuditChainStoreService;
import com.codeaudit.code_audit_backend.model.AuditChainEntity;
import com.codeaudit.code_audit_backend.repository.AuditChainRepository;
import com.codeaudit.code_audit_backend.repository.AuditChainVerdictRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.Arrays;
import java.util.Collections;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * S5/TODO-073：verdictInherited/representativeOf 字段全链路往返——
 * 模型 → attachVerdict 落库 → findVerdicts 读回，继承标记不丢失。
 */
class VerdictInheritanceTest {

    private AuditChainRepository chainRepository;
    private AuditChainVerdictRepository verdictRepository;
    private AuditChainStoreService service;

    @BeforeEach
    void setUp() {
        chainRepository = mock(AuditChainRepository.class);
        AuditChainEdgeRepositoryHolder edgeRepo = new AuditChainEdgeRepositoryHolder();
        verdictRepository = mock(AuditChainVerdictRepository.class);
        service = new AuditChainStoreService(chainRepository, edgeRepo.repo,
                verdictRepository, new ObjectMapper(),
                mock(org.springframework.jdbc.core.JdbcTemplate.class));
        when(verdictRepository.save(any(AuditChainVerdictEntity.class)))
                .thenAnswer(inv -> inv.getArgument(0));
    }

    @Test
    void 继承判定落库_字段往返不丢失() {
        AuditChainEntity entity = new AuditChainEntity();
        entity.setId(11L);
        entity.setChainId("chain-rep");
        when(chainRepository.findByVulnerabilityIdAndChainId(99L, "chain-rep"))
                .thenReturn(Optional.of(entity));

        // 继承判定：verdictInherited=true, representativeOf 指向代表元
        ChainVerdict inherited = ChainVerdict.builder()
                .verdict(ChainVerdict.Verdict.REFUTED)
                .refuteReason(ChainVerdict.RefuteReason.SANITIZER_ON_ALL_PATHS)
                .evidenceRefs(Collections.singletonList(EvidenceRef.builder()
                        .file("src/B.java").lineStart(3).build()))
                .model("glm-test")
                .verdictInherited(Boolean.TRUE)
                .representativeOf("chain-representative-abc")
                .build();

        AuditChainVerdictEntity saved = service.attachVerdictByChainId(99L, "chain-rep", inherited);

        // 落库字段完整
        assertEquals(Boolean.TRUE, saved.getVerdictInherited());
        assertEquals("chain-representative-abc", saved.getRepresentativeOf());

        // 读回往返
        when(verdictRepository.findByChainIdOrderByIdAsc("chain-rep"))
                .thenReturn(Collections.singletonList(saved));
        ChainVerdict readBack = service.findVerdictsByChainId("chain-rep").get(0);
        assertEquals(Boolean.TRUE, readBack.getVerdictInherited());
        assertEquals("chain-representative-abc", readBack.getRepresentativeOf());
    }

    @Test
    void 直接判定_继承字段为null_不误标() {
        AuditChainEntity entity = new AuditChainEntity();
        entity.setId(12L);
        entity.setChainId("chain-direct");
        when(chainRepository.findByVulnerabilityIdAndChainId(99L, "chain-direct"))
                .thenReturn(Optional.of(entity));

        ChainVerdict direct = ChainVerdict.builder()
                .verdict(ChainVerdict.Verdict.CONFIRMED)
                .model("glm-test")
                .build(); // 不设 inherited 字段

        AuditChainVerdictEntity saved = service.attachVerdictByChainId(99L, "chain-direct", direct);
        assertNull(saved.getVerdictInherited()); // 直接判定：null（非 true 非 false——未折叠路径）
        assertNull(saved.getRepresentativeOf());
    }

    /** 内部辅助：edge repo mock 持有类（避免顶层 import 冲突）。 */
    private static final class AuditChainEdgeRepositoryHolder {
        final com.codeaudit.code_audit_backend.repository.AuditChainEdgeRepository repo =
                mock(com.codeaudit.code_audit_backend.repository.AuditChainEdgeRepository.class);
    }
}
