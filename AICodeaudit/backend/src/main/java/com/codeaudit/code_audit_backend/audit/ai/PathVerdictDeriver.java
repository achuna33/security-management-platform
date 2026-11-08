package com.codeaudit.code_audit_backend.audit.ai;

import com.alibaba.fastjson2.JSON;
import com.codeaudit.code_audit_backend.audit.ai.AuditTargetGrouper.GroupMember;
import com.codeaudit.code_audit_backend.model.VulnerabilityAuditPath;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 组会话判定派生器：语义组（{@link AuditTargetGrouper}）代表路径的 AI 会话出结论后，
 * 把结论回填到组内其余成员路径行——不再逐路径发起 LLM 会话。
 *
 * <p>派生是「同语义问题共享答案」：分组键含 root/sink/proofStatus，组内差异只在中段
 * 排列组合。包装 JSON 只保留代表答案预览 + 来源指针（聚合 JSON 会内嵌 pathResults 全文，
 * 必须保持紧凑），全文经 derivedFrom.pathId 可溯源。</p>
 *
 * <p>失败不派生：组会话 failed/skipped 时成员仅同步终态标记（不继承错误结论），
 * 由补审轮重试组会话后重新派生。</p>
 */
@Component
@Slf4j
@RequiredArgsConstructor
public class PathVerdictDeriver {

    /** 派生结果内保留的代表答案预览上限（字符）：全文经 derivedFrom.pathId 溯源。 */
    static final int REPRESENTATIVE_PREVIEW_CHARS = 2000;

    private final VulnerabilityAuditPathService vulnerabilityAuditPathService;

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
