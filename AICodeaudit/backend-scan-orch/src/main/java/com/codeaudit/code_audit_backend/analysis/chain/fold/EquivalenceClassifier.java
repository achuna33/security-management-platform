package com.codeaudit.code_audit_backend.analysis.chain.fold;

import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain;
import com.codeaudit.code_audit_backend.analysis.chain.model.CoverageNote;
import com.codeaudit.code_audit_backend.analysis.chain.model.EntryPointType;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * S5/TODO-073：等价类折叠（母方案 KD3 后半）。
 * 按 eqClassKey 折叠；代表元选择：入口曝光优先级（HTTP_ROUTE &gt; RPC &gt; MQ &gt; CRON &gt; CLI
 * &gt; UNKNOWN/INTERNAL）→ 链最长 → chainId 字典序；同类成员判定继承（继承标志由消费侧落库）。
 * 折叠不丢类：BOUNDED 截断只可能丢成员链，代表元保留（类可见性不丢）。
 */
public final class EquivalenceClassifier {

    public static final class FoldedClass {
        public final String eqClassKey;
        public final AuditChain representative;
        public final List<AuditChain> members;

        FoldedClass(String eqClassKey, AuditChain representative, List<AuditChain> members) {
            this.eqClassKey = eqClassKey;
            this.representative = representative;
            this.members = Collections.unmodifiableList(members);
        }

        public int size() {
            return members.size();
        }
    }

    private static final List<EntryPointType> ENTRY_PRIORITY;
    static {
        List<EntryPointType> priority = new ArrayList<EntryPointType>();
        priority.add(EntryPointType.HTTP_ROUTE);
        priority.add(EntryPointType.RPC);
        priority.add(EntryPointType.MQ_LISTENER);
        priority.add(EntryPointType.CRON);
        priority.add(EntryPointType.CLI);
        priority.add(EntryPointType.UNKNOWN);
        priority.add(EntryPointType.INTERNAL);
        ENTRY_PRIORITY = priority;
    }

    private EquivalenceClassifier() {
    }

    /** 折叠：同 eqClassKey 聚为一类；无键的链各自成类（key=chainId）。输出按代表元 chainId 排序。 */
    public static List<FoldedClass> fold(List<AuditChain> chains) {
        Map<String, List<AuditChain>> byKey = new LinkedHashMap<String, List<AuditChain>>();
        if (chains != null) {
            for (AuditChain chain : chains) {
                if (chain == null) {
                    continue;
                }
                String key = StringUtils.hasText(chain.getEqClassKey()) ? chain.getEqClassKey()
                        : chain.getChainId();
                List<AuditChain> list = byKey.get(key);
                if (list == null) {
                    list = new ArrayList<AuditChain>();
                    byKey.put(key, list);
                }
                list.add(chain);
            }
        }
        List<FoldedClass> classes = new ArrayList<FoldedClass>(byKey.size());
        for (Map.Entry<String, List<AuditChain>> entry : byKey.entrySet()) {
            List<AuditChain> members = new ArrayList<AuditChain>(entry.getValue());
            AuditChain representative = selectRepresentative(members);
            classes.add(new FoldedClass(entry.getKey(), representative, members));
        }
        Collections.sort(classes, new Comparator<FoldedClass>() {
            @Override
            public int compare(FoldedClass a, FoldedClass b) {
                return a.representative.getChainId().compareTo(b.representative.getChainId());
            }
        });
        return classes;
    }

    /** 代表元：入口曝光 &gt; 链最长（边数）&gt; chainId 字典序（全序确定）。 */
    public static AuditChain selectRepresentative(List<AuditChain> members) {
        AuditChain best = null;
        for (AuditChain chain : members) {
            if (best == null || compareRepresentative(chain, best) < 0) {
                best = chain;
            }
        }
        return best;
    }

    private static int compareRepresentative(AuditChain a, AuditChain b) {
        int byEntry = Integer.compare(entryPriority(a), entryPriority(b));
        if (byEntry != 0) {
            return byEntry;
        }
        int lenA = a.getEdges() == null ? 0 : a.getEdges().size();
        int lenB = b.getEdges() == null ? 0 : b.getEdges().size();
        if (lenA != lenB) {
            return Integer.compare(lenB, lenA); // 长链优先
        }
        return a.getChainId().compareTo(b.getChainId());
    }

    private static int entryPriority(AuditChain chain) {
        if (chain.getEntry() == null || chain.getEntry().getType() == null) {
            return ENTRY_PRIORITY.size();
        }
        int index = ENTRY_PRIORITY.indexOf(chain.getEntry().getType());
        return index >= 0 ? index : ENTRY_PRIORITY.size();
    }

    /** 类级覆盖标注：任一成员 BOUNDED 则类标注 BOUNDED（宁可保守）。 */
    public static CoverageNote classCoverage(FoldedClass foldedClass) {
        for (AuditChain member : foldedClass.members) {
            if (member.getCoverage() != null
                    && CoverageNote.Status.BOUNDED.equals(member.getCoverage().getStatus())) {
                return member.getCoverage();
            }
        }
        AuditChain representative = foldedClass.representative;
        return representative.getCoverage() != null ? representative.getCoverage()
                : CoverageNote.builder().status(CoverageNote.Status.COMPLETE).build();
    }
}
