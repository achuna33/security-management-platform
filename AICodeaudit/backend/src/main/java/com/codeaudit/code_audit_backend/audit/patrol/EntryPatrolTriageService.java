package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.dto.ProjectFindingDTO;
import com.codeaudit.code_audit_backend.dto.UpdateFindingStatusRequest;
import com.codeaudit.code_audit_backend.finding.FindingDiffResultCache;
import com.codeaudit.code_audit_backend.finding.FindingStatus;
import com.codeaudit.code_audit_backend.finding.FindingTriageService;
import com.codeaudit.code_audit_backend.model.EntryPatrolResult;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.EntryPatrolResultRepository;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * 入口巡检「采信 Agent 论证 / 驳回」：把论证卡上的人工结论落到处置上，并留下流水。
 *
 * <p>链路：巡检结果行（{@link EntryPatrolResult}）→ 它关联的快照行（{@code vulnerabilityId}；
 * 一审 review 行经深审新建的漏洞在 {@code deepVulnerabilityId}）→ 快照行的 {@code findingId}。</p>
 * <ul>
 * <li>有关联台账：走台账处置 {@link FindingTriageService#updateFindingStatus}——操作人取当前登录用户，
 * 备注写「入口巡检：采信 Agent 论证」或「入口巡检：驳回，原因：…」，台账流水（status_change）自然留痕，
 * 快照行状态与漏洞运营同步由台账域照常处理；</li>
 * <li>只有快照行（没有台账，或台账行已不存在）：直接更新快照行状态，没有流水可写。</li>
 * </ul>
 *
 * <p>只有结论为 confirmed / review 的结果行可以处置；其余结论（rejected = 入口安全、skipped、failed）
 * 没有可采纳的论证，返回 409 并写明原因。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class EntryPatrolTriageService {

    /** 采信时写进台账的备注。 */
    static final String REMARK_ADOPT = "入口巡检：采信 Agent 论证";
    /** 驳回时写进台账的备注前缀，后面接驳回原因。 */
    static final String REMARK_REJECT_PREFIX = "入口巡检：驳回，原因：";
    /** 驳回原因的长度上限（字符）。 */
    static final int REASON_MAX_LENGTH = 500;

    static final String CODE_RESULT_NOT_FOUND = "RESULT_NOT_FOUND";
    static final String CODE_VERDICT_NOT_TRIAGEABLE = "VERDICT_NOT_TRIAGEABLE";
    static final String CODE_NO_LINKED_SNAPSHOT = "NO_LINKED_SNAPSHOT";
    static final String CODE_SNAPSHOT_NOT_FOUND = "SNAPSHOT_NOT_FOUND";
    static final String CODE_REASON_REQUIRED = "REASON_REQUIRED";
    static final String CODE_REASON_TOO_LONG = "REASON_TOO_LONG";
    static final String CODE_LEDGER_UPDATE_REJECTED = "LEDGER_UPDATE_REJECTED";

    private final EntryPatrolResultRepository resultRepository;
    private final VulnerabilityRepository vulnerabilityRepository;
    private final ProjectFindingRepository projectFindingRepository;
    private final FindingTriageService findingTriageService;
    private final FindingDiffResultCache findingDiffResultCache;

    /** 采信 Agent 论证：结论为「存在漏洞」，处置为已确认。 */
    @Transactional
    public PatrolTriageResult adopt(Long resultId, String operator) {
        return triage(resultId, FindingStatus.CONFIRMED, REMARK_ADOPT, operator);
    }

    /** 驳回 Agent 论证：处置为误报，驳回原因必填（≤500 字），随备注进台账流水。 */
    @Transactional
    public PatrolTriageResult reject(Long resultId, String reason, String operator) {
        String trimmedReason = validateReason(reason);
        return triage(resultId, FindingStatus.FALSE_POSITIVE, REMARK_REJECT_PREFIX + trimmedReason, operator);
    }

    /** 驳回原因校验：非空、不超过 500 字；返回去掉首尾空白后的原因。 */
    static String validateReason(String reason) {
        String trimmed = reason == null ? "" : reason.trim();
        if (trimmed.isEmpty()) {
            throw new EntryPatrolTriageException(400, CODE_REASON_REQUIRED, "驳回原因不能为空");
        }
        if (trimmed.length() > REASON_MAX_LENGTH) {
            throw new EntryPatrolTriageException(400, CODE_REASON_TOO_LONG,
                    "驳回原因不能超过 " + REASON_MAX_LENGTH + " 字，当前 " + trimmed.length() + " 字");
        }
        return trimmed;
    }

    // ── 处置状态回显（2026-12-11 产品评审 P0-2）─────────────────────────────
    // verdict（confirmed/review/rejected）是模型审读结论，批次终态即固化，处置不回写；
    // 人工采信/驳回落在台账/快照行 status 上。结果行补 dispositionStatus 让前端
    // 呈现「复核 N · 待处理 X · 已处置 Y」，两个维度分开呈现，语义互不污染。

    /**
     * 处置状态批量查询：快照行 id → 当前状态（open 之外均视为已处置）。
     */
    public Map<Long, String> dispositionStatuses(Collection<Long> snapshotIds) {
        if (snapshotIds == null || snapshotIds.isEmpty()) {
            return Collections.emptyMap();
        }
        Map<Long, String> out = new HashMap<>();
        for (Vulnerability v : vulnerabilityRepository.findAllById(snapshotIds)) {
            out.put(v.getId(), v.getStatus());
        }
        return out;
    }

    /**
     * 给 v1 结果响应行补充 {@code dispositionStatus}：快照优先级与 {@link #triage} 一致
     * ——{@code vulnerabilityId} 优先，缺省退 {@code deepVulnerabilityId}；无关联快照的行置 null。
     */
    public void enrichDispositionStatus(List<Map<String, Object>> rows) {
        if (rows == null || rows.isEmpty()) {
            return;
        }
        Set<Long> ids = new HashSet<>();
        for (Map<String, Object> row : rows) {
            Long primary = asLong(row.get("vulnerabilityId"));
            Long fallback = primary != null ? null : asLong(row.get("deepVulnerabilityId"));
            if (primary != null) ids.add(primary);
            if (fallback != null) ids.add(fallback);
        }
        if (ids.isEmpty()) {
            return;
        }
        Map<Long, String> statuses = dispositionStatuses(ids);
        for (Map<String, Object> row : rows) {
            Long primary = asLong(row.get("vulnerabilityId"));
            Long snapshotId = primary != null ? primary : asLong(row.get("deepVulnerabilityId"));
            row.put("dispositionStatus", snapshotId != null ? statuses.get(snapshotId) : null);
        }
    }

    private static Long asLong(Object value) {
        return value instanceof Number ? ((Number) value).longValue() : null;
    }

    private PatrolTriageResult triage(Long resultId, FindingStatus status, String remark, String operator) {
        EntryPatrolResult result = resultRepository.findById(resultId)
                .orElseThrow(() -> new EntryPatrolTriageException(404, CODE_RESULT_NOT_FOUND,
                        "巡检结果不存在: " + resultId));
        assertTriageable(result);

        Long snapshotId = result.getVulnerabilityId() != null ? result.getVulnerabilityId()
                : result.getDeepVulnerabilityId();
        if (snapshotId == null) {
            throw new EntryPatrolTriageException(409, CODE_NO_LINKED_SNAPSHOT,
                    "该巡检结果没有关联漏洞快照行，无法采信或驳回");
        }
        Vulnerability snapshot = vulnerabilityRepository.findById(snapshotId)
                .orElseThrow(() -> new EntryPatrolTriageException(409, CODE_SNAPSHOT_NOT_FOUND,
                        "巡检结果关联的漏洞快照行不存在: " + snapshotId));
        ProjectFinding finding = snapshot.getFindingId() == null ? null
                : projectFindingRepository.findById(snapshot.getFindingId()).orElse(null);
        if (finding != null) {
            return updateLedger(finding, snapshot, result, status, remark, operator);
        }
        return updateSnapshotOnly(snapshot, status);
    }

    /** 结论不是 confirmed / review 的结果行没有可采纳的论证：409，并写明当前的结论（原样，便于对账）。 */
    private static void assertTriageable(EntryPatrolResult result) {
        String raw = result.getVerdict() == null ? "" : result.getVerdict().trim();
        String verdict = raw.toLowerCase(Locale.ROOT);
        if ("confirmed".equals(verdict) || "review".equals(verdict)) {
            return;
        }
        throw new EntryPatrolTriageException(409, CODE_VERDICT_NOT_TRIAGEABLE,
                "该巡检结果的结论为 " + (raw.isEmpty() ? "（空）" : raw)
                        + "，只有 confirmed（存在漏洞）或 review（需人工复核）的结果可以采信或驳回");
    }

    /** 走台账：状态流转、流水、快照行同步都交给台账域，这里只负责把备注与操作人带过去。 */
    private PatrolTriageResult updateLedger(ProjectFinding finding, Vulnerability snapshot, EntryPatrolResult result,
                                            FindingStatus status, String remark, String operator) {
        UpdateFindingStatusRequest request = new UpdateFindingStatusRequest();
        request.setStatus(status.getValue());
        request.setRemark(remark);
        ProjectFindingDTO updated;
        try {
            updated = findingTriageService.updateFindingStatus(
                    projectIdOf(finding, snapshot, result), finding.getId(), request, operator);
        } catch (FindingTriageService.FindingTriageException ex) {
            throw new EntryPatrolTriageException(ex.getStatus(), CODE_LEDGER_UPDATE_REJECTED, ex.getMessage());
        }
        String effectiveStatus = updated != null && updated.getStatus() != null && !updated.getStatus().trim().isEmpty()
                ? updated.getStatus().trim() : status.getValue();
        return new PatrolTriageResult(finding.getId(), snapshot.getId(), effectiveStatus);
    }

    /** 只有快照行：直接改快照行状态。没有台账就没有流水可写；版本对比缓存与快照口径的状态变更保持一致地失效。 */
    private PatrolTriageResult updateSnapshotOnly(Vulnerability snapshot, FindingStatus status) {
        snapshot.setStatus(status.getValue());
        Vulnerability saved = vulnerabilityRepository.save(snapshot);
        if (saved.getProject() != null && saved.getProject().getId() != null) {
            findingDiffResultCache.invalidateProjectAfterCommit(saved.getProject().getId());
        }
        return new PatrolTriageResult(null, saved.getId(), status.getValue());
    }

    /** 台账处置按项目校验归属：优先台账自己的项目，其次快照行的项目，最后巡检结果行记录的项目。 */
    private static Long projectIdOf(ProjectFinding finding, Vulnerability snapshot, EntryPatrolResult result) {
        if (finding.getProject() != null && finding.getProject().getId() != null) {
            return finding.getProject().getId();
        }
        if (snapshot.getProject() != null && snapshot.getProject().getId() != null) {
            return snapshot.getProject().getId();
        }
        return result.getProjectId();
    }

    /** 处置结果：{@code findingId} 为 null 表示这一行只有快照、没有台账。 */
    @lombok.Value
    public static class PatrolTriageResult {
        Long findingId;
        Long snapshotId;
        String status;
    }

    /** 处置失败：{@code status} 是 HTTP 状态（400 / 404 / 409），{@code code} 是稳定原因码，{@code message} 给人看。 */
    public static class EntryPatrolTriageException extends RuntimeException {
        private final int status;
        private final String code;

        public EntryPatrolTriageException(int status, String code, String message) {
            super(message);
            this.status = status;
            this.code = code;
        }

        public int getStatus() {
            return status;
        }

        public String getCode() {
            return code;
        }
    }
}
