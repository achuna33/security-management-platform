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

    // ── W2（AVUL-SAST-00022004 复发形态整改）：派生入口守门 ────────────────────

    @Test
    void entryMismatchMemberIsNotDerivedAndMarkedNeedsReview() {
        PathVerdictDeriver deriver = deriverWith(controllerHeadResolver(true));
        VulnerabilityAuditPath representative = representativeWithChain(7L,
                chain("com.acme.mall.resource.FileController.upload(...)V", "save(...)V", "write(...)V"));
        GroupMember avatarMember = chainMember(201L,
                chain("com.acme.mall.resource.FileController.avatar(...)V", "save(...)V", "write(...)V"));
        GroupMember uploadMember = chainMember(202L,
                chain("com.acme.mall.resource.FileController.upload(...)V", "save(...)V", "write(...)V"));
        when(pathService.saveDerivedPathResult(eq(202L), anyString(), eq(900L),
                anyString(), eq("存在漏洞！"), any(), anyInt()))
                .thenAnswer(invocation -> savedPath(202L));

        List<VulnerabilityAuditPath> derived = deriver.deriveMembers(
                Arrays.asList(avatarMember, uploadMember), representative, "groupkey1234567890", null, 3);

        // avatar 成员与代表（upload）入口锚不同 → 不派生（不同 Controller 入口不共享 POC）
        assertEquals(1, derived.size());
        assertEquals(Long.valueOf(202L), derived.get(0).getId());
        verify(pathService, never()).saveDerivedPathResult(eq(201L), anyString(),
                any(Long.class), anyString(), anyString(), any(), anyInt());
        verify(pathService).savePathIssue(eq(201L), eq("needs_review"),
                eq("GROUP_ENTRY_MISMATCH"), anyString(), isNull(), eq(3));
    }

    @Test
    void truncatedMemberWithoutAnchorStillDerived() {
        PathVerdictDeriver deriver = deriverWith(controllerHeadResolver(true));
        VulnerabilityAuditPath representative = representativeWithChain(7L,
                chain("com.acme.mall.resource.FileController.avatar(...)V", "save(...)V"));
        // 截断链成员（链上无入口命中 → 锚不可解析）→ 无事实不裁决，照常派生
        GroupMember truncatedMember = chainMember(203L,
                chain("com.acme.mall.resource.FileStorageService.save(...)V", "write(...)V"));
        when(pathService.saveDerivedPathResult(eq(203L), anyString(), eq(900L),
                anyString(), eq("存在漏洞！"), any(), anyInt()))
                .thenAnswer(invocation -> savedPath(203L));

        List<VulnerabilityAuditPath> derived = deriver.deriveMembers(
                Collections.singletonList(truncatedMember), representative, "groupkey1234567890", null, 1);

        assertEquals(1, derived.size());
        verify(pathService, never()).savePathIssue(any(Long.class), anyString(),
                anyString(), anyString(), any(), anyInt());
    }

    @Test
    void entryGateSkippedWhenFactsUnavailable() {
        PathVerdictDeriver deriver = deriverWith(controllerHeadResolver(false));
        VulnerabilityAuditPath representative = representativeWithChain(7L,
                chain("com.acme.mall.resource.FileController.upload(...)V", "save(...)V"));
        GroupMember avatarMember = chainMember(204L,
                chain("com.acme.mall.resource.FileController.avatar(...)V", "save(...)V"));
        when(pathService.saveDerivedPathResult(eq(204L), anyString(), eq(900L),
                anyString(), eq("存在漏洞！"), any(), anyInt()))
                .thenAnswer(invocation -> savedPath(204L));

        // 事实不可得（清单空/服务缺席/开关关）→ 回落旧口径照常派生
        List<VulnerabilityAuditPath> derived = deriver.deriveMembers(
                Collections.singletonList(avatarMember), representative, "groupkey1234567890", null, 1);

        assertEquals(1, derived.size());
        verify(pathService, never()).savePathIssue(any(Long.class), anyString(),
                anyString(), anyString(), any(), anyInt());
    }

    @Test
    void rederiveSkipsMismatchedEntryMember() {
        PathVerdictDeriver deriver = deriverWith(controllerHeadResolver(true));
        VulnerabilityAuditPath representative = representativeWithChain(7L,
                chain("com.acme.mall.resource.FileController.upload(...)V", "save(...)V"));
        representative.setDerivedFrom(null);
        // 成员行 derivedFrom=900（旧批量轮派生）；avatar 成员与代表入口锚不同
        VulnerabilityAuditPath mismatchedMember = memberPath(205L);
        mismatchedMember.setVulnerabilityId(100L);
        mismatchedMember.setDerivedFrom(900L);
        mismatchedMember.setProjectId(7L);
        mismatchedMember.setGroupKey("groupkey1234567890");
        mismatchedMember.setAiAuditConclusion("存在漏洞！");
        mismatchedMember.setCallGraphJson(
                chain("com.acme.mall.resource.FileController.avatar(...)V", "save(...)V"));
        VulnerabilityAuditPath matchingMember = memberPath(206L);
        matchingMember.setVulnerabilityId(100L);
        matchingMember.setDerivedFrom(900L);
        matchingMember.setProjectId(7L);
        matchingMember.setGroupKey("groupkey1234567890");
        matchingMember.setCallGraphJson(
                chain("com.acme.mall.resource.FileController.upload(...)V", "save(...)V"));
        when(pathService.findPath(900L)).thenReturn(representative);
        when(pathService.listActivePaths(100L))
                .thenReturn(Arrays.asList(representative, mismatchedMember, matchingMember));
        when(pathService.saveDerivedPathResult(eq(206L), eq("groupkey1234567890"), eq(900L),
                anyString(), eq("存在漏洞！"), any(), anyInt()))
                .thenAnswer(invocation -> savedPath(206L));

        List<VulnerabilityAuditPath> rederived = deriver.rederiveMembersOfRepresentative(
                900L, null, 2);

        // 锚一致的成员照常对齐；锚不一致的成员不跟随（否则 P6 会把错位结论再传播一遍）
        assertEquals(1, rederived.size());
        assertEquals(Long.valueOf(206L), rederived.get(0).getId());
        verify(pathService, never()).saveDerivedPathResult(eq(205L), anyString(),
                any(Long.class), anyString(), anyString(), any(), anyInt());
        verify(pathService).savePathIssue(eq(205L), eq("needs_review"),
                eq("GROUP_ENTRY_MISMATCH"), anyString(), isNull(), eq(2));
    }

    // ---- fixtures ----

    /** 组装带解析器 stub 的派生器（解析器与链解析器均为包内可见字段直设）。 */
    private PathVerdictDeriver deriverWith(ChainEntryAnchorResolver resolver) {
        PathVerdictDeriver deriver = new PathVerdictDeriver(pathService);
        deriver.entryAnchorResolver = resolver;
        deriver.callChainCodeExtractor = new CallChainCodeExtractor();
        return deriver;
    }

    /**
     * 入口清单语义 stub：链首是 Controller 入口（类名含 FileController）→ 锚=链首签名；
     * 否则（截断链）无命中返回 null——与真实「第一个命中入口清单的节点」形态对齐。
     */
    private static ChainEntryAnchorResolver controllerHeadResolver(final boolean available) {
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
                String head = nodes.get(0).getLogicalSignature();
                return head != null && head.contains("FileController") ? head : null;
            }
        };
    }

    /** 带 projectId 的代表路径行（锚解析需要 projectId 与链 JSON）。 */
    private static VulnerabilityAuditPath representativeWithChain(Long projectId, String callGraphJson) {
        VulnerabilityAuditPath path = representative("存在漏洞！", "REPRESENTATIVE_FULL_ANSWER");
        path.setProjectId(projectId);
        path.setCallGraphJson(callGraphJson);
        return path;
    }

    private static GroupMember chainMember(Long pathId, String callGraphJson) {
        GroupMember groupMember = member(pathId);
        groupMember.getPath().setCallGraphJson(callGraphJson);
        return groupMember;
    }

    /** 构造 parseCallChainNodes 可解析的单链 callGraph JSON（与 AuditTargetGrouperTest 同构）。 */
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
