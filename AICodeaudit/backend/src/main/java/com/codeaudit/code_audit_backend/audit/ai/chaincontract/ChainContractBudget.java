package com.codeaudit.code_audit_backend.audit.ai.chaincontract;

import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain;
import com.codeaudit.code_audit_backend.analysis.chain.model.CoverageNote;
import com.codeaudit.code_audit_backend.analysis.chain.model.EntryPointType;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Set;

/**
 * 注入/校验同源预算（TODO-153/PR-C，修复 D4「cap 不一致」——注入 cap 40 而校验期望全量，
 * 链数超 cap 时机制上必然违规）。
 * <p>
 * 注入段、repair 定位、校验期望<b>都使用同一 cap 后的列表</b>：cap 确定性（稳定排序，
 * 同输入同输出），两次独立调用（注入期/校验期）得到逐字节一致的期望集。
 * 稳定排序口径：缺失兜底链优先（SAST_CHAIN_NOT_ENUMERATED——绝不静默原则：被 cap 掉的
 * 兜底链等于把丢链静默化）→ 入口曝光优先级（HTTP_ROUTE&gt;RPC&gt;MQ&gt;CRON&gt;CLI&gt;
 * UNKNOWN&gt;INTERNAL）→ chainId 字典序；截取后恢复原相对顺序。
 * {@code max <= 0} 视为不截断（与 ChainContractPrompts.DEFAULT_MAX_CHAINS 兜底口径一致）。
 */
public final class ChainContractBudget {

    private static final List<EntryPointType> ENTRY_PRIORITY;
    static {
        ENTRY_PRIORITY = Collections.unmodifiableList(Arrays.asList(
                EntryPointType.HTTP_ROUTE, EntryPointType.RPC, EntryPointType.MQ_LISTENER,
                EntryPointType.CRON, EntryPointType.CLI, EntryPointType.UNKNOWN,
                EntryPointType.INTERNAL));
    }

    private ChainContractBudget() {
    }

    /** 截断：稳定排序取前 max，恢复原相对顺序；max&lt;=0、null 或未超量时原样返回（null → 空列表）。 */
    public static List<AuditChain> cap(List<AuditChain> all, int max) {
        if (all == null) {
            return Collections.emptyList();
        }
        if (all.isEmpty() || max <= 0 || all.size() <= max) {
            return all;
        }
        List<AuditChain> sorted = new ArrayList<AuditChain>(all);
        Collections.sort(sorted, ChainContractBudget::compare);
        Set<AuditChain> keep = Collections.newSetFromMap(new IdentityHashMap<AuditChain, Boolean>());
        keep.addAll(sorted.subList(0, max));
        List<AuditChain> result = new ArrayList<AuditChain>(keep.size());
        for (AuditChain chain : all) {
            if (keep.contains(chain)) {
                result.add(chain);
            }
        }
        return result;
    }

    /** 被 cap 掉的链数（截断诚实：事件 detail 用）。 */
    public static int droppedCount(List<AuditChain> all, int max) {
        if (all == null || max <= 0 || all.size() <= max) {
            return 0;
        }
        return all.size() - max;
    }

    /** 被 cap 掉的链 id 样本（前 sampleSize 条，按稳定排序的落选序）。 */
    public static List<String> droppedChainIds(List<AuditChain> all, int max, int sampleSize) {
        List<String> dropped = new ArrayList<String>();
        if (all == null || max <= 0 || all.size() <= max || sampleSize <= 0) {
            return dropped;
        }
        List<AuditChain> sorted = new ArrayList<AuditChain>(all);
        Collections.sort(sorted, ChainContractBudget::compare);
        for (AuditChain chain : sorted.subList(max, sorted.size())) {
            if (dropped.size() >= sampleSize) {
                break;
            }
            if (chain != null && StringUtils.hasText(chain.getChainId())) {
                dropped.add(chain.getChainId());
            }
        }
        return dropped;
    }

    /** 排序口径：缺失兜底优先 → 入口曝光 → chainId 字典序（null 键最后）。 */
    private static int compare(AuditChain a, AuditChain b) {
        int ma = isMissingFallback(a) ? 0 : 1;
        int mb = isMissingFallback(b) ? 0 : 1;
        if (ma != mb) {
            return ma - mb;
        }
        int byEntry = Integer.compare(entryPriority(a), entryPriority(b));
        if (byEntry != 0) {
            return byEntry;
        }
        String idA = a == null ? null : a.getChainId();
        String idB = b == null ? null : b.getChainId();
        if (idA == null && idB == null) {
            return 0;
        }
        if (idA == null) {
            return 1;
        }
        if (idB == null) {
            return -1;
        }
        return idA.compareTo(idB);
    }

    /** 缺失兜底链判定：coverage.reason 以 SAST_CHAIN_NOT_ENUMERATED 开头（PR-B 兜底口径）。 */
    private static boolean isMissingFallback(AuditChain chain) {
        if (chain == null || chain.getCoverage() == null
                || chain.getCoverage().getReason() == null) {
            return false;
        }
        return chain.getCoverage().getReason()
                .startsWith(ChainEnumerationAuditor.MISSING_COVERAGE_REASON_PREFIX);
    }

    private static int entryPriority(AuditChain chain) {
        if (chain == null || chain.getEntry() == null || chain.getEntry().getType() == null) {
            return ENTRY_PRIORITY.size();
        }
        int index = ENTRY_PRIORITY.indexOf(chain.getEntry().getType());
        return index >= 0 ? index : ENTRY_PRIORITY.size();
    }
}
