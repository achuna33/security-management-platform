package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.audit.ai.DefectScreeningPolicy;
import com.codeaudit.code_audit_backend.dto.ProjectFindingDTO;
import com.codeaudit.code_audit_backend.model.User;
import com.codeaudit.code_audit_backend.repository.UserRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import com.codeaudit.code_audit_backend.service.VulnerabilityService.TaintPathStats;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 台账轻量行增强（结果体验重做 §9 / 设计文档 11.2 A2）：台账实体不存漏洞类型与引擎判定，
 * 这些字段按当页 findingId 回查快照行补上。每次调用对每一类数据只做固定次数的批量查询
 * （IN 分片，每 500 个 id 一片），不随行数增长——没有 N+1。
 *
 * <p>取不到就留 null，不伪造默认值：没有快照行的台账（历史发现行已被清理、存量待复核）没有
 * engineVerdict / vulnType / snapshotId；没有 finding_evidence 的行没有路径统计与输入源标记。</p>
 *
 * <p>回查是辅助信息：任一批量查询失败只记日志、相关字段保持 null，不让列表或已成功的处置请求整体失败。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class FindingRowEnhancer {

    /** IN 分片上限：把单条 SQL 的参数个数控制在稳妥范围（MySQL 无硬限制，这里是保守值）。 */
    static final int IN_CLAUSE_CHUNK = 500;

    private final VulnerabilityRepository vulnerabilityRepository;
    private final VulnerabilityService vulnerabilityService;
    private final UserRepository userRepository;

    /** 取当页行所需的全部快照事实并回填。 */
    public void enrich(List<ProjectFindingDTO> rows) {
        if (rows == null || rows.isEmpty()) {
            return;
        }
        Set<Long> findingIds = new LinkedHashSet<Long>();
        for (ProjectFindingDTO row : rows) {
            if (row != null && row.getId() != null) {
                findingIds.add(row.getId());
            }
        }
        enrich(rows, snapshotFacts(findingIds));
    }

    /** 用已取好的快照事实回填（大范围聚合先把事实取一次，再分批回填，避免重复回查）。 */
    public void enrich(List<ProjectFindingDTO> rows, Map<Long, FindingSnapshotFacts> facts) {
        if (rows == null || rows.isEmpty()) {
            return;
        }
        Map<Long, String> representativeTypes = new HashMap<Long, String>();
        for (FindingSnapshotFacts factsOfOne : facts.values()) {
            if (factsOfOne.getSnapshotId() != null) {
                representativeTypes.put(factsOfOne.getSnapshotId(), factsOfOne.getVulnType());
            }
        }
        Map<Long, TaintPathStats> pathStats = resolveTaintPathStats(representativeTypes);
        Set<Long> assigneeIds = new LinkedHashSet<Long>();
        for (ProjectFindingDTO row : rows) {
            if (row != null && row.getAssigneeUserId() != null) {
                assigneeIds.add(row.getAssigneeUserId());
            }
        }
        Map<Long, String> assigneeNames = assigneeNames(assigneeIds);

        for (ProjectFindingDTO row : rows) {
            if (row == null) {
                continue;
            }
            FindingSnapshotFacts factsOfOne = row.getId() == null ? null : facts.get(row.getId());
            if (factsOfOne != null) {
                row.setSnapshotId(factsOfOne.getSnapshotId());
                row.setDiffStatus(factsOfOne.getDiffStatus());
                row.setChainCount(factsOfOne.getChainCount());
                row.setVulnType(factsOfOne.getVulnType());
                row.setEngineVerdict(factsOfOne.getEngineVerdict());
                row.setConfidenceScore(factsOfOne.getConfidenceScore());
                TaintPathStats stats = factsOfOne.getSnapshotId() == null
                        ? null : pathStats.get(factsOfOne.getSnapshotId());
                if (stats != null) {
                    row.setPathTotal(stats.getPathTotal());
                    row.setPathCompleted(stats.getPathCompleted());
                    row.setInputSourceMark(stats.getInputSourceMark());
                }
            }
            // 与发现看板同口径：没有任何链路行命中「需 LLM 鉴别」即为 false（未补记时为 null）
            row.setRequiresLlmScreening(factsOfOne != null && factsOfOne.isRequiresLlmScreening());
            if (row.getAssigneeUserId() != null) {
                row.setAssigneeName(assigneeNames.get(row.getAssigneeUserId()));
            }
        }
    }

    /**
     * 按 findingId 批量取快照事实。代表行 = auditTask.id 最大的一行（同任务取 id 最小，
     * 与发现列表按 finding 折叠时的代表约定一致）；无任务的巡检行排在最后。
     * 每片 2 次查询（快照行投影 + 甄别投影），与片内的行数无关。
     */
    public Map<Long, FindingSnapshotFacts> snapshotFacts(Collection<Long> findingIds) {
        Map<Long, FindingSnapshotFacts> facts = new HashMap<Long, FindingSnapshotFacts>();
        if (findingIds == null || findingIds.isEmpty()) {
            return facts;
        }
        List<Long> distinctIds = new ArrayList<Long>();
        for (Long findingId : new LinkedHashSet<Long>(findingIds)) {
            if (findingId != null) {
                distinctIds.add(findingId);
            }
        }
        Map<Long, List<Object[]>> rowsByFinding = new HashMap<Long, List<Object[]>>();
        Set<Long> screeningFlagged = new HashSet<Long>();
        for (List<Long> chunk : partition(distinctIds, IN_CLAUSE_CHUNK)) {
            rowsByFinding.putAll(loadLedgerRows(chunk));
            screeningFlagged.addAll(loadScreeningFlagged(chunk));
        }
        for (Long findingId : distinctIds) {
            List<Object[]> rows = rowsByFinding.get(findingId);
            if (rows == null || rows.isEmpty()) {
                facts.put(findingId, new FindingSnapshotFacts(findingId, null, null, null, null,
                        null, null, null, screeningFlagged.contains(findingId)));
                continue;
            }
            Object[] representative = rows.get(0);
            for (Object[] row : rows) {
                if (compareRecency(row, representative) < 0) {
                    representative = row;
                }
            }
            facts.put(findingId, new FindingSnapshotFacts(findingId,
                    longValue(representative[1]),
                    text(representative[2]),
                    text(representative[3]),
                    representative[4] == null ? null : Boolean.valueOf(toBoolean(representative[4])),
                    doubleValue(representative[5]),
                    text(representative[6]),
                    rows.size(),
                    screeningFlagged.contains(findingId)));
        }
        return facts;
    }

    /** 批量解析负责人用户名：只回用户名，不回邮箱、角色等其它用户信息。 */
    public Map<Long, String> assigneeNames(Collection<Long> userIds) {
        Map<Long, String> names = new HashMap<Long, String>();
        if (userIds == null || userIds.isEmpty()) {
            return names;
        }
        try {
            for (User user : userRepository.findAllById(userIds)) {
                if (user != null && user.getId() != null) {
                    names.put(user.getId(), user.getUsername());
                }
            }
        } catch (Exception ex) {
            log.warn("批量解析台账负责人用户名失败，assigneeName 保持为空: {}", ex.getMessage());
        }
        return names;
    }

    /** 代表快照行的路径统计与输入源标记（与 /api/defects 行同一算法）；没有证据的行不出现。 */
    private Map<Long, TaintPathStats> resolveTaintPathStats(Map<Long, String> representativeTypes) {
        if (representativeTypes.isEmpty()) {
            return Collections.<Long, TaintPathStats>emptyMap();
        }
        try {
            Map<Long, TaintPathStats> stats = vulnerabilityService.resolveTaintPathStats(representativeTypes);
            return stats != null ? stats : Collections.<Long, TaintPathStats>emptyMap();
        } catch (Exception ex) {
            log.warn("批量解析台账行的路径统计失败，pathTotal/pathCompleted/inputSourceMark 保持为空: {}",
                    ex.getMessage());
            return Collections.<Long, TaintPathStats>emptyMap();
        }
    }

    private Map<Long, List<Object[]>> loadLedgerRows(List<Long> chunk) {
        Map<Long, List<Object[]>> rowsByFinding = new HashMap<Long, List<Object[]>>();
        try {
            for (Object[] row : vulnerabilityRepository.findLedgerRowsByFindingIds(chunk)) {
                Long findingId = row == null ? null : longValue(row[0]);
                if (findingId == null) {
                    continue;
                }
                List<Object[]> rows = rowsByFinding.get(findingId);
                if (rows == null) {
                    rows = new ArrayList<Object[]>();
                    rowsByFinding.put(findingId, rows);
                }
                rows.add(row);
            }
        } catch (Exception ex) {
            log.warn("批量回查台账代表快照行失败，快照行派生字段保持为空: {}", ex.getMessage());
        }
        return rowsByFinding;
    }

    private Set<Long> loadScreeningFlagged(List<Long> chunk) {
        Set<Long> flagged = new HashSet<Long>();
        try {
            for (Object[] row : vulnerabilityRepository.findScreeningRowsByFindingIds(chunk)) {
                if (row != null && row[0] != null && DefectScreeningPolicy.requiresLlmScreening(
                        (String) row[1], (String) row[2])) {
                    flagged.add(((Number) row[0]).longValue());
                }
            }
        } catch (Exception ex) {
            log.warn("批量回查台账甄别标记失败，requiresLlmScreening 按未命中处理: {}", ex.getMessage());
        }
        return flagged;
    }

    /**
     * 行的新旧：auditTask.id 大者在前（最新任务），同任务（或都没有任务）取 id 小者在前。
     * 不依赖数据库的 NULL 排序，在内存里比较。
     *
     * @return 负数表示 a 排在 b 前面
     */
    static int compareRecency(Object[] a, Object[] b) {
        long taskA = longValue(a[7]) == null ? Long.MIN_VALUE : longValue(a[7]);
        long taskB = longValue(b[7]) == null ? Long.MIN_VALUE : longValue(b[7]);
        if (taskA != taskB) {
            return taskA > taskB ? -1 : 1;
        }
        long idA = longValue(a[1]) == null ? Long.MAX_VALUE : longValue(a[1]);
        long idB = longValue(b[1]) == null ? Long.MAX_VALUE : longValue(b[1]);
        return idA < idB ? -1 : idA > idB ? 1 : 0;
    }

    static List<List<Long>> partition(List<Long> ids, int chunkSize) {
        List<List<Long>> chunks = new ArrayList<List<Long>>();
        for (int start = 0; start < ids.size(); start += chunkSize) {
            chunks.add(new ArrayList<Long>(ids.subList(start, Math.min(start + chunkSize, ids.size()))));
        }
        return chunks;
    }

    private static Long longValue(Object value) {
        return value instanceof Number ? ((Number) value).longValue() : null;
    }

    private static Double doubleValue(Object value) {
        return value instanceof Number ? ((Number) value).doubleValue() : null;
    }

    private static boolean toBoolean(Object value) {
        return value instanceof Boolean ? (Boolean) value : Boolean.parseBoolean(String.valueOf(value));
    }

    private static String text(Object value) {
        return value != null ? String.valueOf(value) : null;
    }
}
