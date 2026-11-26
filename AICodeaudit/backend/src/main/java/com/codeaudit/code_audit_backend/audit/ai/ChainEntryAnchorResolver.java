package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.audit.ai.PocRouteConsistency.RouteFact;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.util.Collections;
import java.util.List;

/**
 * 链路入口锚解析（AVUL-SAST-00022004 复发形态整改 W1/W2 共用事实源）：
 * 从链首向链尾找第一个命中入口清单（{@code entry_inventory} 冻结）的节点，返回其
 * logicalSignature——组键与派生守门据此区分「同入口」与「不同入口」。
 *
 * <p>背景：语义组键此前以链首当 root，隐含前提「链根=入口」。链路截断到 Service 层时
 * 两条不同 Controller 入口的链 root/sink 全同，被折叠进同一语义组后派生回填共享同一 POC
 * （avatar 链打出 upload 路由）。入口锚化后：同入口照旧组化（成本不变），不同入口各成组，
 * 截断链（清单可得但链上无入口命中）不组化——宁可多开会话，不共享错位 POC。</p>
 *
 * <p>诚实面三态（事实可得性优先）：事实不可得（服务缺席/开关关/清单空）→ 调用方回落旧口径，
 * 不裁决；事实可得且命中 → 锚参与组键与派生比对；事实可得但链上无命中 → 调用方不组化/
 * 比对不通过。类锚优先（调用图节点只带类全限定名，与读侧 {@code chainHeadClassAnchorOf}
 * 同口径），节点 properties 带 file 时叠加文件锚。</p>
 */
@Component
public class ChainEntryAnchorResolver {

    /** 行为开关：关闭即整体回落旧口径（组键=链首、派生不校验），回滚通道。包内可见供单测直设。 */
    @Value("${ai.audit.path-grouping.entry-anchored-enabled:true}")
    boolean enabled;

    /** 服务缺席（未装配）= 事实不可得，回落旧口径；字段包内可见供单测直接注入替身。 */
    @Autowired(required = false)
    EntryRouteFactsService entryRouteFactsService;

    /**
     * 入口事实是否可得：服务在场 + 开关开 + 清单非空。
     * false 时调用方回落旧口径（组键=链首、派生不校验），等价于整改前行为。
     */
    public boolean entryFactsAvailable(Long projectId) {
        if (!enabled || projectId == null || entryRouteFactsService == null) {
            return false;
        }
        return entryRouteFactsService.hasEntries(projectId);
    }

    /**
     * 链上第一个命中入口清单的节点 logicalSignature。
     *
     * @return 锚；事实不可得、链为空或无任何节点命中（截断链）返回 null
     */
    public String entryAnchorOf(Long projectId, List<CallChainNode> nodes) {
        if (!entryFactsAvailable(projectId) || nodes == null || nodes.isEmpty()) {
            return null;
        }
        for (CallChainNode node : nodes) {
            if (node == null || !StringUtils.hasText(node.getMethodName())) {
                continue;
            }
            List<String[]> fileAnchors = StringUtils.hasText(node.getFile())
                    ? Collections.singletonList(new String[]{node.getFile(), node.getMethodName()})
                    : Collections.<String[]>emptyList();
            List<String[]> classAnchors = StringUtils.hasText(node.getClassName())
                    ? Collections.singletonList(new String[]{node.getClassName(), node.getMethodName()})
                    : Collections.<String[]>emptyList();
            List<RouteFact> facts = entryRouteFactsService.entryRouteFactsFor(
                    projectId, fileAnchors, classAnchors);
            if (facts != null && !facts.isEmpty()) {
                return node.getLogicalSignature();
            }
        }
        return null;
    }
}
