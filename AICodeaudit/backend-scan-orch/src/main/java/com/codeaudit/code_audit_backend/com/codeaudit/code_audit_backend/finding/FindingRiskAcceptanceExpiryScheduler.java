package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.dto.UpdateFindingStatusRequest;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.List;

/**
 * 风险接受到期重开（结果体验重做 §8.1 Q4 / 设计文档 §9.4「风险接受到期」）。
 *
 * <p>现有逻辑只在漏洞再次被扫描报出时才检查过期；一直没再报出的风险接受会永久挂着。
 * 本任务每天一次把 {@code status=risk_accepted} 且 {@code statusExpiresAt < now} 的台账重开为 open：
 * 走 {@link FindingTriageService#updateFindingStatus} 的标准流转——流水（action=status_change）、
 * 备注写「风险接受已到期」、清空 resolutionType、台账变更事件（finding.status_changed）、
 * 快照行状态同步、漏洞运营同步，全部与人工改状态同一条路径，不另起一套写库逻辑。</p>
 *
 * <p>已忽略（ignored）也允许填到期时间，但本任务只重开风险接受——「忽略到期后怎么办」尚未定，
 * 不替产品做决定。</p>
 *
 * <p>进程归属与 {@link FindingSlaScheduler} 相同：@EnableScheduling 只在 backend 主进程开启。</p>
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class FindingRiskAcceptanceExpiryScheduler {

    /** 重开时写入台账备注与流水快照的说明。 */
    static final String REOPEN_REMARK = "风险接受已到期";

    /** 系统操作人：流水的 operatorUsername。 */
    static final String REOPEN_OPERATOR = "system";

    private final FindingRegistryProperties properties;
    private final ProjectFindingRepository projectFindingRepository;
    private final FindingTriageService findingTriageService;

    /**
     * 每天一次（默认 03:30，凌晨低谷；早于 08:00 的 SLA 逾期扫描，重开的条目当天就能被逾期提醒覆盖）。
     * cron 取 finding.risk-acceptance-expire-cron，置 "-" 即停用（Spring 的 CRON_DISABLED）。
     */
    @Scheduled(cron = "${finding.risk-acceptance-expire-cron:0 30 3 * * ?}")
    public void reopenExpiredRiskAcceptances() {
        if (!properties.isRegistryEnabled()) {
            return;
        }
        int reopened = reopenExpired(LocalDateTime.now());
        if (reopened > 0) {
            log.info("Finding risk acceptance expiry reopen completed reopened={}", reopened);
        }
    }

    /**
     * 重开所有已到期的风险接受；逐条独立事务，单条失败不拖累其余。
     *
     * @return 实际重开的条数
     */
    public int reopenExpired(LocalDateTime now) {
        List<ProjectFinding> expired = projectFindingRepository.findByStatusAndStatusExpiresAtBefore(
                FindingStatus.RISK_ACCEPTED.getValue(), now);
        int reopened = 0;
        for (ProjectFinding finding : expired) {
            if (finding == null || finding.getId() == null || finding.getProject() == null) {
                continue;
            }
            try {
                if (reopenOne(finding.getId(), finding.getProject().getId(), now)) {
                    reopened++;
                }
            } catch (Exception ex) {
                log.warn("风险接受到期重开失败 findingId={}: {}", finding.getId(), ex.getMessage());
            }
        }
        return reopened;
    }

    private boolean reopenOne(Long findingId, Long projectId, LocalDateTime now) {
        // 查询与重开之间用户可能已经改过状态：以写库前的最新状态为准，只重开「仍是风险接受且已到期」的条目
        ProjectFinding latest = projectFindingRepository.findById(findingId).orElse(null);
        if (latest == null
                || !FindingStatus.RISK_ACCEPTED.getValue().equals(latest.getStatus())
                || latest.getStatusExpiresAt() == null
                || !latest.getStatusExpiresAt().isBefore(now)) {
            return false;
        }
        UpdateFindingStatusRequest request = new UpdateFindingStatusRequest();
        request.setStatus(FindingStatus.OPEN.getValue());
        request.setRemark(REOPEN_REMARK);
        findingTriageService.updateFindingStatus(projectId, findingId, request, REOPEN_OPERATOR);
        return true;
    }
}
