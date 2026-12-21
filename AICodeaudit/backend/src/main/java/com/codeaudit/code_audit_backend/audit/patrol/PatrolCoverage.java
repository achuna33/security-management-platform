package com.codeaudit.code_audit_backend.audit.patrol;

import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.scan.inventory.EntryRecord;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 巡检覆盖口径（TODO-227 / W1，INV-P5）：入口清单里的每个入口在本批结束时必有归宿——
 * 本批已审、复用既有终态结论、或未纳入（带原因与清单）。恒等式：
 * <pre>inventoryTotal = selected + reused + Σ excluded[].count</pre>
 *
 * <p>此前选入循环对低于门槛的入口直接 {@code continue}、不计入任何计数，摘要分母是选入数：
 * 基线项目清单 145、巡检 107，漏斗显示"跳过 0"——覆盖声明不可证伪。</p>
 *
 * <p>选入结果与原口径逐项一致（同序同成员）：门槛 → 复用集合 → 单批上限，先到先得。</p>
 */
final class PatrolCoverage {

    static final String REASON_PRIORITY_FLOOR = "PRIORITY_FLOOR";
    static final String REASON_ENTRY_CAP = "ENTRY_CAP";
    static final String REASON_BUDGET_TOKENS = "BUDGET_TOKENS";
    static final String REASON_BUDGET_TIME = "BUDGET_TIME";
    static final String REASON_PROVIDER_QUOTA = "PROVIDER_QUOTA";
    static final String REASON_CANCELLED = "CANCELLED";

    static final String STATE_COMPLETE = "COMPLETE";
    static final String STATE_PARTIAL = "PARTIAL";

    /** 未纳入原因的稳定输出顺序（与运行期出现顺序无关）。 */
    private static final String[] REASON_ORDER = {
            REASON_PRIORITY_FLOOR, REASON_ENTRY_CAP, REASON_BUDGET_TOKENS, REASON_BUDGET_TIME,
            REASON_PROVIDER_QUOTA, REASON_CANCELLED};

    private PatrolCoverage() {
    }

    /** 选入结果：{@code selected} 为待派发清单；{@code reused} 为复用既有结论的入口；其余按原因归入未纳入。 */
    static final class Selection {
        private final List<EntryRecord> selected = new ArrayList<EntryRecord>();
        private final List<String> reused = new ArrayList<String>();
        private final Map<String, List<String>> excluded = new LinkedHashMap<String, List<String>>();
        private final int inventoryTotal;

        Selection(int inventoryTotal) {
            this.inventoryTotal = inventoryTotal;
        }

        List<EntryRecord> getSelected() {
            return selected;
        }

        int getInventoryTotal() {
            return inventoryTotal;
        }

        void exclude(String reason, String logicalId) {
            List<String> bucket = excluded.get(reason);
            if (bucket == null) {
                bucket = new ArrayList<String>();
                excluded.put(reason, bucket);
            }
            bucket.add(logicalId);
        }
    }

    /**
     * @param skipEntryKeys 复用既有结论、本批不再审的入口身份键（{@link PatrolEntryKey}：逻辑键 + 文件路径）。
     *                      PHP 的逻辑键只有「类名@方法」，按逻辑键匹配会把另一个文件里的同名入口一起跳掉。
     */
    static Selection select(List<EntryRecord> inventory, int floor, int cap, Set<String> skipEntryKeys) {
        List<EntryRecord> safe = inventory != null ? inventory : java.util.Collections.<EntryRecord>emptyList();
        Selection selection = new Selection(safe.size());
        for (EntryRecord record : safe) {
            if (record == null || record.getLogicalId() == null) {
                continue;
            }
            if (record.getPriorityScore() < floor) {
                selection.exclude(REASON_PRIORITY_FLOOR, record.getLogicalId());
            } else if (skipEntryKeys != null && skipEntryKeys.contains(PatrolEntryKey.of(record))) {
                selection.reused.add(record.getLogicalId());
            } else if (selection.selected.size() >= cap) {
                selection.exclude(REASON_ENTRY_CAP, record.getLogicalId());
            } else {
                selection.selected.add(record);
            }
        }
        return selection;
    }

    /**
     * 覆盖摘要。{@code notAudited}：已选入但本批没有得到判定的入口（{@link PatrolEntryKey 入口身份键} → 原因码，
     * 如 token 熔断、配额缓审），从 {@code selected} 移入对应未纳入分组，使恒等式在运行期熔断下仍成立。
     * 按身份键查而不按逻辑键：同名的两个入口一个审了一个没审时，只把没审的那个移出去。
     * {@code failed} / {@code deferred}：已送审但失败的入口数、因配额缓审的入口数。
     */
    static JSONObject toJson(Selection selection, Map<String, String> notAudited, int failed, int deferred) {
        Map<String, List<String>> excluded = new LinkedHashMap<String, List<String>>();
        for (Map.Entry<String, List<String>> group : selection.excluded.entrySet()) {
            excluded.put(group.getKey(), new ArrayList<String>(group.getValue()));
        }
        int audited = 0;
        for (EntryRecord record : selection.selected) {
            String reason = notAudited != null ? notAudited.get(PatrolEntryKey.of(record)) : null;
            if (reason != null) {
                List<String> bucket = excluded.get(reason);
                if (bucket == null) {
                    bucket = new ArrayList<String>();
                    excluded.put(reason, bucket);
                }
                bucket.add(record.getLogicalId());
            } else {
                audited++;
            }
        }
        int excludedTotal = 0;
        JSONArray excludedJson = new JSONArray();
        for (String reason : REASON_ORDER) {
            List<String> bucket = excluded.get(reason);
            if (bucket == null || bucket.isEmpty()) {
                continue;
            }
            excludedTotal += bucket.size();
            JSONObject group = new JSONObject();
            group.put("reason", reason);
            group.put("count", bucket.size());
            group.put("entries", new JSONArray(bucket));
            excludedJson.add(group);
        }
        JSONObject coverage = new JSONObject();
        coverage.put("coverageState",
                excludedTotal > 0 || failed > 0 || deferred > 0 ? STATE_PARTIAL : STATE_COMPLETE);
        coverage.put("inventoryTotal", selection.getInventoryTotal());
        coverage.put("selected", audited);
        coverage.put("dispatched", selection.selected.size());
        coverage.put("reused", selection.reused.size());
        coverage.put("deferred", deferred);
        coverage.put("excluded", excludedJson);
        return coverage;
    }
}
