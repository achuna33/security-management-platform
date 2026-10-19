package com.codeaudit.code_audit_backend.service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 漏洞行按 finding 归并的纯函数（展示层去重，16678/16652 案例）：
 * vulnerabilities 表是「每链一行」，同一 finding（同漏洞编号）的多条链路行会被
 * 缺陷列表逐条重复展示。这里把行按 findingKey 折叠为一组，代表=最小行 id
 * （链路枚举按深度优先落库，首行≈最深链），并携带 chainCount 供 UI 展示。
 *
 * <p>分组键：findingId 优先 → findingFingerprint 回退 → 无两者各自成组。
 * 仅影响列表/统计口径，不改变行级数据与状态语义。</p>
 */
public final class DefectFindingGrouper {

    private DefectFindingGrouper() {
    }

    /** 一个 finding 组：代表行 id + 组内行数 + 组内全部行 id（按 id 升序）+ 组类型。 */
    public static final class FindingGroup {
        private final Long representativeId;
        private final String type;
        private final List<Long> rowIds;

        FindingGroup(Long representativeId, String type) {
            this.representativeId = representativeId;
            this.type = type;
            this.rowIds = new ArrayList<Long>();
        }

        public Long getRepresentativeId() {
            return representativeId;
        }

        /** 组类型（同 finding 同规则同类型；取代表行）。 */
        public String getType() {
            return type;
        }

        public List<Long> getRowIds() {
            return rowIds;
        }

        public int getChainCount() {
            return rowIds.size();
        }
    }

    /**
     * 对按 id 升序的轻量行投影分组。
     *
     * @param lightRows 每行 [id, findingId, findingFingerprint, type]（顺序数组，来自仓库投影查询）
     * @return 有序组列表（代表 id 升序）
     */
    public static List<FindingGroup> groupLightRows(List<Object[]> lightRows) {
        List<FindingGroup> groups = new ArrayList<FindingGroup>();
        if (lightRows == null || lightRows.isEmpty()) {
            return groups;
        }
        Map<String, FindingGroup> byKey = new LinkedHashMap<String, FindingGroup>();
        for (Object[] row : lightRows) {
            Long id = asLong(row != null && row.length > 0 ? row[0] : null);
            if (id == null) {
                continue;
            }
            Long findingId = asLong(row.length > 1 ? row[1] : null);
            String fingerprint = asString(row.length > 2 ? row[2] : null);
            String type = asString(row.length > 3 ? row[3] : null);
            String key = findingKey(id, findingId, fingerprint);
            FindingGroup group = byKey.get(key);
            if (group == null) {
                group = new FindingGroup(id, type);
                byKey.put(key, group);
                groups.add(group);
            }
            group.getRowIds().add(id);
        }
        return groups;
    }

    /** 组的稳定键：findingId → 指纹 → 单行独立（避免不同 finding 的行误并组）。 */
    static String findingKey(Long rowId, Long findingId, String fingerprint) {
        if (findingId != null) {
            return "fid:" + findingId;
        }
        if (fingerprint != null && !fingerprint.trim().isEmpty()) {
            return "fp:" + fingerprint;
        }
        return "row:" + rowId;
    }

    private static Long asLong(Object value) {
        if (value == null) {
            return null;
        }
        if (value instanceof Number) {
            return Long.valueOf(((Number) value).longValue());
        }
        try {
            return Long.valueOf(String.valueOf(value));
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static String asString(Object value) {
        return value != null ? String.valueOf(value) : null;
    }
}
