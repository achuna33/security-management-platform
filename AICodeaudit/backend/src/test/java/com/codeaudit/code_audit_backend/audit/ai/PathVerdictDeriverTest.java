package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.audit.ai.AuditTargetGrouper.GroupMember;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.model.VulnerabilityAuditPath;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class PathVerdictDeriverTest {

    @Mock
    private VulnerabilityAuditPathService pathService;

    @Test
    void derivesMembersFromRepresentativeConclusionWithCompactWrapper() {
        PathVerdictDeriver deriver = new PathVerdictDeriver(pathService);
        VulnerabilityAuditPath representative = representative("存在漏洞！", "REPRESENTATIVE_FULL_ANSWER");
        List<GroupMember> members = Arrays.asList(
                member(201L), member(202L));
        when(pathService.saveDerivedPathResult(eq(201L), anyString(), eq(900L),
                anyString(), eq("存在漏洞！"), any(), anyInt()))
                .thenAnswer(invocation -> invocation.getArgument(0) == null ? null : savedPath(201L));
        when(pathService.saveDerivedPathResult(eq(202L), anyString(), eq(900L),
                anyString(), eq("存在漏洞！"), any(), anyInt()))
                .thenAnswer(invocation -> savedPath(202L));

        List<VulnerabilityAuditPath> derived = deriver.deriveMembers(
                members, representative, "groupkey1234567890", null, 3);

        assertEquals(2, derived.size());
        ArgumentCaptor<String> resultCaptor = ArgumentCaptor.forClass(String.class);
        verify(pathService).saveDerivedPathResult(eq(201L), eq("groupkey1234567890"), eq(900L),
                resultCaptor.capture(), eq("存在漏洞！"), any(), eq(3));
        String wrapped = resultCaptor.getValue();
        assertTrue(wrapped.contains("\"derived\":true"));
        assertTrue(wrapped.contains("\"pathId\":900"));
        assertTrue(wrapped.contains("\"groupKey\":\"groupkey1234\""));
        assertTrue(wrapped.contains("REPRESENTATIVE_FULL_ANSWER"));
    }

    @Test
    void previewIsCappedToLimit() {
        StringBuilder big = new StringBuilder();
        for (int i = 0; i < 500; i++) {
            big.append("abcdefghij");
        }
        VulnerabilityAuditPath representative = representative("不是漏洞！", big.toString());
        String wrapped = PathVerdictDeriver.wrapDerivedResult(representative, "k", 5);
        assertTrue(wrapped.length() < big.length());
        assertTrue(wrapped.contains("全文见派生来源路径"));
    }

    @Test
    void noDerivationWhenRepresentativeHasNoConclusion() {
        PathVerdictDeriver deriver = new PathVerdictDeriver(pathService);
        VulnerabilityAuditPath representative = representative(null, null);

        List<VulnerabilityAuditPath> derived = deriver.deriveMembers(
                Collections.singletonList(member(201L)), representative, "k", null, 3);

        assertTrue(derived.isEmpty());
        verify(pathService, never()).saveDerivedPathResult(any(Long.class), anyString(),
                any(Long.class), anyString(), anyString(), any(), anyInt());
    }

    @Test
    void marksMembersIssueWithoutDeriving() {
        PathVerdictDeriver deriver = new PathVerdictDeriver(pathService);

        deriver.markMembersIssue(Arrays.asList(member(201L), member(202L)),
                "failed", "GROUP_SESSION_FAILED", "组会话失败", null, 0);

        verify(pathService).savePathIssue(eq(201L), eq("failed"), eq("GROUP_SESSION_FAILED"),
                eq("组会话失败"), isNull(), eq(0));
        verify(pathService).savePathIssue(eq(202L), eq("failed"), eq("GROUP_SESSION_FAILED"),
                eq("组会话失败"), isNull(), eq(0));
        verify(pathService, never()).saveDerivedPathResult(any(Long.class), anyString(),
                any(Long.class), anyString(), anyString(), any(), anyInt());
    }

    @Test
    void deriveFailsSoftWhenMemberSaveThrows() {
        PathVerdictDeriver deriver = new PathVerdictDeriver(pathService);
        VulnerabilityAuditPath representative = representative("需要人工复核", "answer");
        when(pathService.saveDerivedPathResult(eq(201L), anyString(), any(Long.class),
                anyString(), anyString(), any(), anyInt()))
                .thenThrow(new IllegalStateException("row locked"));
        when(pathService.saveDerivedPathResult(eq(202L), anyString(), any(Long.class),
                anyString(), anyString(), any(), anyInt()))
                .thenAnswer(invocation -> savedPath(202L));

        List<VulnerabilityAuditPath> derived = deriver.deriveMembers(
                Arrays.asList(member(201L), member(202L)), representative, "k", null, 1);

        assertEquals(1, derived.size());
        assertEquals(Long.valueOf(202L), derived.get(0).getId());
    }

    // ── P6：代表路径被单发 force 重审后，旧派生成员零成本再对齐 ───────────────

    @Test
    void rederiveMembersOfRepresentativeRealignsStaleDerivedConclusions() {
        PathVerdictDeriver deriver = new PathVerdictDeriver(pathService);
        VulnerabilityAuditPath representative = representative("不是漏洞！", "NEW_REP_ANSWER");
        // 成员行 derivedFrom=900（旧批量轮派生），仍持旧结论「存在漏洞！」
        VulnerabilityAuditPath staleMember = memberPath(201L);
        staleMember.setVulnerabilityId(100L);
        staleMember.setDerivedFrom(900L);
        staleMember.setGroupKey("groupkey1234567890");
        staleMember.setAiAuditConclusion("存在漏洞！");
        VulnerabilityAuditPath unrelated = memberPath(202L);
        unrelated.setVulnerabilityId(100L);
        when(pathService.findPath(900L)).thenReturn(representative);
        when(pathService.listActivePaths(100L))
                .thenReturn(Arrays.asList(representative, staleMember, unrelated));
        when(pathService.saveDerivedPathResult(eq(201L), eq("groupkey1234567890"), eq(900L),
                anyString(), eq("不是漏洞！"), any(), anyInt()))
                .thenAnswer(invocation -> savedPath(201L));

        List<VulnerabilityAuditPath> rederived = deriver.rederiveMembersOfRepresentative(
                900L, null, 2);

        assertEquals(1, rederived.size());
        assertEquals(Long.valueOf(201L), rederived.get(0).getId());
        // 非派生成员（无 derivedFrom 指针）不被触碰
        verify(pathService, never()).saveDerivedPathResult(eq(202L), anyString(),
                any(Long.class), anyString(), anyString(), any(), anyInt());
    }

    @Test
    void rederiveSkipsWhenRepresentativeHasNoWhitelistedConclusion() {
        PathVerdictDeriver deriver = new PathVerdictDeriver(pathService);
        VulnerabilityAuditPath representative = representative(null, null);
        when(pathService.findPath(900L)).thenReturn(representative);

        assertTrue(deriver.rederiveMembersOfRepresentative(900L, null, 1).isEmpty());
        verify(pathService, never()).saveDerivedPathResult(any(Long.class), anyString(),
                any(Long.class), anyString(), anyString(), any(), anyInt());
    }

    // ---- fixtures ----

    private static VulnerabilityAuditPath representative(String conclusion, String result) {
        VulnerabilityAuditPath path = new VulnerabilityAuditPath();
        path.setId(900L);
        path.setVulnerabilityId(100L);
        path.setAiAuditConclusion(conclusion);
        path.setAiAuditResult(result);
        return path;
    }

    private static GroupMember member(Long pathId) {
        return new GroupMember(vuln(pathId * 10), memberPath(pathId), 1);
    }

    private static VulnerabilityAuditPath memberPath(Long pathId) {
        VulnerabilityAuditPath path = new VulnerabilityAuditPath();
        path.setId(pathId);
        path.setVulnerabilityId(pathId * 10);
        return path;
    }

    private static VulnerabilityDTO vuln(Long id) {
        VulnerabilityDTO vuln = new VulnerabilityDTO();
        vuln.setId(id);
        return vuln;
    }

    private static VulnerabilityAuditPath savedPath(Long pathId) {
        VulnerabilityAuditPath path = memberPath(pathId);
        path.setStatus("saved");
        return path;
    }
}
