package com.codeaudit.code_audit_backend.audit.ai;

import com.alibaba.fastjson2.JSON;
import com.codeaudit.code_audit_backend.audit.ai.AuditTargetGrouper.GroupMember;
import com.codeaudit.code_audit_backend.model.VulnerabilityAuditPath;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 组会话判定派生器：语义组（{@link AuditTargetGrouper}）代表路径的 AI 会话出结论后，
 * 把结论回填到组内其余成员路径行——不再逐路径发起 LLM 会话。
 *
 * <p>派生是「同语义问题共享答案」：分组键含入口锚/root/sink/proofStatus，组内差异只在
 * 中段排列组合。包装 JSON 只保留代表答案预览 + 来源指针（聚合 JSON 会内嵌 pathResults 全文，
 * 必须保持紧凑），全文经 derivedFrom.pathId 可溯源。</p>
 *
 * <p>失败不派生：组会话 failed/skipped 时成员仅同步终态标记（不继承错误结论），
 * 由补审轮重试组会话后重新派生。</p>
 *
 * <p>入口不一致不派生（AVUL-SAST-00022004 复发形态整改 W2）：成员与代表入口锚都可解析且
 * 不同 → 不同 Controller 入口不共享组会话结论（结论含 POC，错位复制会让 avatar 链打出
 * upload 路由），标 {@code GROUP_ENTRY_MISMATCH} 交由单路径重审；任一方锚不可解析（截断链/
 * 解析失败/入口事实不可得）→ 照常派生，不误拦（诚实面：无事实不裁决）。P6 再对齐同口径，
 * 防止代表重审后旧错位结论再次传播。</p>
 */
@Component
@Slf4j
@RequiredArgsConstructor
public class PathVerdictDeriver {

    /** 派生结果内保留的代表答案预览上限（字符）：全文经 derivedFrom.pathId 溯源。 */
    static final int REPRESENTATIVE_PREVIEW_CHARS = 2000;

    /** 入口不一致守门码（AVUL-SAST-00022004 复发形态整改 W2）：落 last_error_code，聚合 → PATH_REVIEW_REQUIRED。 */
    public static final String GROUP_ENTRY_MISMATCH = "GROUP_ENTRY_MISMATCH";

    private final VulnerabilityAuditPathService vulnerabilityAuditPathService;

    /** 入口锚解析（W2 守门事实源）；服务缺席 = 事实不可得 = 不裁决。包内可见供单测注入替身。 */
    @Autowired(required = false)
    ChainEntryAnchorResolver entryAnchorResolver;

    /** 链节点解析（锚的输入）；缺席时按空链处理 = 锚不可解析 = 不裁决。包内可见供单测注入。 */
    @Autowired(required = false)
    CallChainCodeExtractor callChainCodeExtractor;

    /**
     * 把代表路径的已落库结论派生到成员路径行。
     *
     * @return 成功派生的成员路径行（已含 groupKey/derivedFrom 元数据）
     */
    public List<VulnerabilityAuditPath> deriveMembers(List<GroupMember> members,
                                                      VulnerabilityAuditPath representative,
                                                      String groupKey,
                                                      HitDefectAuditModelSnapshot modelSnapshot,
                                                      int llmCalls) {
        if (members == null || members.isEmpty() || representative == null) {
            return Collections.emptyList();
        }
        String conclusion = representative.getAiAuditConclusion();
        // 代表无白名单结论（如守卫改写前异常态）时不派生，交由补审/复核，宁缺毋滥
        if (conclusion == null || conclusion.trim().isEmpty()) {
            log.warn("组会话代表路径无结论，跳过派生 groupKey={} repPathId={}",
                    shortKey(groupKey), representative.getId());
            return Collections.emptyList();
        }
        List<VulnerabilityAuditPath> derived = new ArrayList<VulnerabilityAuditPath>(members.size());
        String wrapped = wrapDerivedResult(representative, groupKey, members.size() + 1);
        for (GroupMember member : members) {
            if (member == null || member.getPath() == null || member.getPath().getId() == null) {
                continue;
            }
            // W2 入口守门：成员与代表入口锚可解析且不同 → 不派生（结论含 POC，错位复制会让
            // avatar 链打出 upload 路由），标 needs_review 交由单路径重审
            if (entryMismatchWithRepresentative(member.getPath(), representative)) {
                markEntryMismatch(member.getPath().getId(), modelSnapshot, llmCalls);
                continue;
            }
            try {
                derived.add(vulnerabilityAuditPathService.saveDerivedPathResult(
                        member.getPath().getId(), groupKey, representative.getId(),
                        wrapped, conclusion, modelSnapshot, llmCalls));
            } catch (Exception e) {
                log.warn("派生回填失败 pathId={} groupKey={}: {}",
                        member.getPath().getId(), shortKey(groupKey), e.getMessage());
            }
        }
        return derived;
    }

    /**
     * P6：组代表路径被单发 force 重审后，把其派生成员的旧结论零成本再对齐。
     *
     * <p>场景：批量审计按语义组派生回填成员后，用户在抽屉里只重审了代表路径（或某成员
     * 恰为代表）——代表拿到新结论，成员仍持旧派生结论，聚合口径与溯源不一致。派生本就是
     * 「同语义组共享答案」的复制回填（无 LLM 成本），故代表结论更新后成员应当跟随。</p>
     *
     * @return 再派生对齐的成员行（无成员/代表无结论时为空）
     */
    public List<VulnerabilityAuditPath> rederiveMembersOfRepresentative(Long representativePathId,
                                                                        HitDefectAuditModelSnapshot modelSnapshot,
                                                                        int llmCalls) {
        if (representativePathId == null) {
            return Collections.emptyList();
        }
        VulnerabilityAuditPath representative = vulnerabilityAuditPathService.findPath(representativePathId);
        if (representative == null || representative.getVulnerabilityId() == null) {
            return Collections.emptyList();
        }
        String conclusion = representative.getAiAuditConclusion();
        // 代表无白名单结论（如守卫改写前异常态）时不对齐，交由补审/复核，宁缺毋滥
        if (conclusion == null || conclusion.trim().isEmpty()) {
            return Collections.emptyList();
        }
        List<VulnerabilityAuditPath> members = new ArrayList<VulnerabilityAuditPath>();
        for (VulnerabilityAuditPath candidate : vulnerabilityAuditPathService
                .listActivePaths(representative.getVulnerabilityId())) {
            if (candidate != null && representativePathId.equals(candidate.getDerivedFrom())
                    && !representativePathId.equals(candidate.getId())) {
                members.add(candidate);
            }
        }
        if (members.isEmpty()) {
            return Collections.emptyList();
        }
        String groupKey = members.get(0).getGroupKey();
        String wrapped = wrapDerivedResult(representative, groupKey, members.size() + 1);
        List<VulnerabilityAuditPath> rederived = new ArrayList<VulnerabilityAuditPath>(members.size());
        for (VulnerabilityAuditPath member : members) {
            // W2 入口守门：与派生同口径——入口锚不一致的成员不跟随代表新结论（否则 P6 会把
            // 错位结论再传播一遍），标 needs_review 交由单路径重审
            if (entryMismatchWithRepresentative(member, representative)) {
                log.warn("[AI审计][路径分组] 再派生入口不一致，跳过对齐 repPathId={} memberPathId={}",
                        representative.getId(), member.getId());
                markEntryMismatch(member.getId(), modelSnapshot, llmCalls);
                continue;
            }
            try {
                rederived.add(vulnerabilityAuditPathService.saveDerivedPathResult(
                        member.getId(), groupKey, representative.getId(),
                        wrapped, conclusion, modelSnapshot, llmCalls));
            } catch (Exception e) {
                log.warn("代表重审后再派生失败 repPathId={} memberPathId={}：{}",
                        representative.getId(), member.getId(), e.getMessage());
            }
        }
        if (!rederived.isEmpty()) {
            log.info("[AI审计][路径分组] 代表路径重审后成员再派生对齐 repPathId={} members={}",
                    representative.getId(), rederived.size());
        }
        return rederived;
    }

    /**
     * 组会话未产出结论（failed/skipped）时给成员同步终态标记——不派生、不继承错误，
     * 由组级补审轮重试后重新派生。
     */
    public void markMembersIssue(List<GroupMember> members, String status, String code, String message,
                                 HitDefectAuditModelSnapshot modelSnapshot, int llmCalls) {
        if (members == null || members.isEmpty()) {
            return;
        }
        for (GroupMember member : members) {
            if (member == null || member.getPath() == null || member.getPath().getId() == null) {
                continue;
            }
            try {
                vulnerabilityAuditPathService.savePathIssue(
                        member.getPath().getId(), status, code, message, modelSnapshot, llmCalls);
            } catch (Exception e) {
                log.warn("组成员终态标记失败 pathId={}: {}", member.getPath().getId(), e.getMessage());
            }
        }
    }

    /**
     * 成员与代表的入口锚是否可解析且不同（W2 裁决条件）。
     * 任一方锚不可解析（入口事实不可得/截断链/链解析失败）→ false 不裁决，照常派生。
     */
    private boolean entryMismatchWithRepresentative(VulnerabilityAuditPath memberPath,
                                                    VulnerabilityAuditPath representative) {
        if (entryAnchorResolver == null || representative == null) {
            return false;
        }
        Long projectId = representative.getProjectId();
        if (!entryAnchorResolver.entryFactsAvailable(projectId)) {
            return false;
        }
        String memberAnchor = entryAnchorResolver.entryAnchorOf(projectId, parseChainNodes(memberPath));
        String repAnchor = entryAnchorResolver.entryAnchorOf(projectId, parseChainNodes(representative));
        return memberAnchor != null && repAnchor != null && !memberAnchor.equals(repAnchor);
    }

    /** 入口不一致成员标记：needs_review + GROUP_ENTRY_MISMATCH（聚合 → PATH_REVIEW_REQUIRED），失败不阻断派生循环。 */
    private void markEntryMismatch(Long memberPathId,
                                   HitDefectAuditModelSnapshot modelSnapshot,
                                   int llmCalls) {
        try {
            vulnerabilityAuditPathService.savePathIssue(memberPathId,
                    VulnerabilityAuditPathService.STATUS_NEEDS_REVIEW, GROUP_ENTRY_MISMATCH,
                    "成员与代表入口锚不一致，组会话结论不派生（AVUL-SAST-00022004 整改 W2）："
                            + "不同 Controller 入口不共享 POC，交由单路径重审",
                    modelSnapshot, llmCalls);
        } catch (Exception e) {
            log.warn("派生入口守门标记失败 pathId={}: {}", memberPathId, e.getMessage());
        }
    }

    private List<CallChainNode> parseChainNodes(VulnerabilityAuditPath path) {
        if (callChainCodeExtractor == null || path == null
                || !StringUtils.hasText(path.getCallGraphJson())) {
            return Collections.emptyList();
        }
        try {
            return callChainCodeExtractor.parseCallChainNodes(path.getCallGraphJson());
        } catch (Exception e) {
            return Collections.emptyList();
        }
    }

    /** 派生包装：紧凑（聚合 JSON 内嵌全文），仅预览 + 溯源指针。 */
    static String wrapDerivedResult(VulnerabilityAuditPath representative, String groupKey, int groupSize) {
        Map<String, Object> wrapped = new LinkedHashMap<String, Object>();
        wrapped.put("derived", Boolean.TRUE);
        Map<String, Object> from = new LinkedHashMap<String, Object>();
        from.put("pathId", representative.getId());
        from.put("defectId", representative.getVulnerabilityId());
        from.put("groupKey", shortKey(groupKey));
        from.put("groupSize", groupSize);
        wrapped.put("derivedFrom", from);
        wrapped.put("conclusion", representative.getAiAuditConclusion());
        wrapped.put("representativeResultPreview",
                preview(representative.getAiAuditResult(), REPRESENTATIVE_PREVIEW_CHARS));
        wrapped.put("note", "本路径与代表路径同语义组（同入口/sink/判定），结论由组会话派生回填");
        return JSON.toJSONString(wrapped);
    }

    static String preview(String text, int maxChars) {
        if (text == null) {
            return null;
        }
        return text.length() <= maxChars ? text : text.substring(0, maxChars) + "…(截断，全文见派生来源路径)";
    }

    static String shortKey(String groupKey) {
        return groupKey != null && groupKey.length() > 12 ? groupKey.substring(0, 12) : groupKey;
    }
}
