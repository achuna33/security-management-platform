package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.audit.ai.AiChatSessionService;
import com.codeaudit.code_audit_backend.entity.AiChatSession;
import com.codeaudit.code_audit_backend.model.EntryPatrolJob;
import com.codeaudit.code_audit_backend.repository.EntryPatrolJobRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;

import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * 巡检批次进度落库器（TODO-191 PR-B）——镜像 {@code JobHitDefectAuditProgressReporter}：
 * 进度/逐类计数写批表，逐入口结果旁路写入动态会话（工作台实时可见思考过程）。
 */
@Slf4j
@RequiredArgsConstructor
public class JobEntryPatrolProgressReporter implements EntryPatrolOrchestrator.ProgressReporter {

    private final Long jobId;
    private final EntryPatrolJobRepository jobRepository;
    private final AtomicBoolean cancelFlag;
    private final AiChatSessionService aiChatSessionService;
    private final AiChatSession session;

    private final AtomicInteger confirmed = new AtomicInteger(0);
    private final AtomicInteger rejected = new AtomicInteger(0);
    private final AtomicInteger review = new AtomicInteger(0);
    private final AtomicInteger skipped = new AtomicInteger(0);
    private final AtomicInteger failed = new AtomicInteger(0);

    @Override
    public void onStart(int totalEntries) {
        updateJob(job -> {
            job.setStatus(EntryPatrolJob.JobStatus.running);
            job.setTotalCount(totalEntries);
            job.setProgressPercent(0);
        });
        recordSession("入口巡检批次启动：共 " + totalEntries + " 个入口（按优先级降序）。");
    }

    @Override
    public void onEntryDone(String logicalId, String verdict, String detail) {
        count(verdict, 1);
        recordSession("[" + verdictZh(verdict) + "] " + logicalId
                + (detail != null && !detail.isEmpty() ? " — " + detail : ""));
    }

    @Override
    public void onEntryRedone(String logicalId, String supersededVerdict, String verdict, String detail) {
        // 补跑成功：上一次记过的那一类撤回一条，再记这次的结论——任务行与摘要的失败数才会一致
        count(supersededVerdict, -1);
        count(verdict, 1);
        recordSession("[" + verdictZh(verdict) + "] " + logicalId
                + (detail != null && !detail.isEmpty() ? " — " + detail : ""));
    }

    @Override
    public void onAuxiliaryUnitDone(String logicalId, String verdict, String detail) {
        // 项目情报 / 业务流单元不是入口：会话里留一行，但不计入入口的五类计数
        recordSession("[" + verdictZh(verdict) + "] " + auxiliaryName(logicalId)
                + (detail != null && !detail.isEmpty() ? " — " + detail : ""));
    }

    @Override
    public void onProgress(int processedCount, int totalCount) {
        int raw = totalCount <= 0 ? 0 : (int) Math.round(processedCount * 100.0 / totalCount);
        // 夹取 0..100：深审二阶段会以原 total 继续上报（processed 可超 total，
        // 实测出现过 200%——gold-diff dev1 基准 2026-11-12 踩坑），展示层不得越界
        final int percent = Math.max(0, Math.min(100, raw));
        updateJob(job -> job.setProgressPercent(percent));
    }

    @Override
    public void onError(String message) {
        updateJob(job -> {
            job.setStatus(EntryPatrolJob.JobStatus.failed);
            job.setErrorMessage(message);
        });
        recordSession("入口巡检批次失败: " + message);
    }

    @Override
    public void onComplete(String summaryJson) {
        updateJob(job -> {
            job.setConfirmedCount(confirmed.get());
            job.setRejectedCount(rejected.get());
            job.setReviewCount(review.get());
            job.setSkippedCount(skipped.get());
            job.setFailedCount(failed.get());
            job.setResultSummary(summaryJson);
            job.setStatus(terminalStatus(Boolean.TRUE.equals(job.getCancelRequested()), summaryJson));
            job.setProgressPercent(100);
        });
        recordSession("入口巡检批次完成：" + summaryJson);
    }

    /**
     * 批次终态（TODO-227 / W1）：用户取消 → 已取消；摘要覆盖口径为 PARTIAL（清单里有入口未纳入、
     * 有入口失败或缓审）→ 部分完成；否则成功。摘要缺失或无法解析按成功（兼容旧摘要）。
     */
    static EntryPatrolJob.JobStatus terminalStatus(boolean cancelled, String summaryJson) {
        if (cancelled) {
            return EntryPatrolJob.JobStatus.cancelled;
        }
        try {
            if (summaryJson != null && !summaryJson.trim().isEmpty()) {
                com.alibaba.fastjson2.JSONObject summary = com.alibaba.fastjson2.JSON.parseObject(summaryJson);
                // TODO-228 / W4-2（INV-P9）：供应商配额耗尽 → 暂停（可续跑），优先于部分完成
                if (Boolean.TRUE.equals(summary.getBoolean("paused"))) {
                    return EntryPatrolJob.JobStatus.paused;
                }
                com.alibaba.fastjson2.JSONObject coverage = summary.getJSONObject("coverage");
                if (coverage != null && PatrolCoverage.STATE_PARTIAL.equals(coverage.getString("coverageState"))) {
                    return EntryPatrolJob.JobStatus.partial;
                }
            }
        } catch (Exception e) {
            log.debug("[EntryPatrol] 批次摘要不可解析，按成功收尾 reason={}", e.getMessage());
        }
        return EntryPatrolJob.JobStatus.success;
    }

    private void updateJob(java.util.function.Consumer<EntryPatrolJob> mutator) {
        try {
            EntryPatrolJob job = jobRepository.findById(jobId).orElse(null);
            if (job == null) {
                return;
            }
            mutator.accept(job);
            jobRepository.save(job);
        } catch (Exception e) {
            log.warn("[EntryPatrol] 批表更新失败 jobId={} reason={}", jobId, e.getMessage());
        }
    }

    private void recordSession(String content) {
        if (session == null || aiChatSessionService == null) {
            return;
        }
        try {
            aiChatSessionService.persistMessage(session, "assistant", "batch_event", content, null);
        } catch (Exception e) {
            log.debug("[EntryPatrol] 会话记录失败 jobId={}: {}", jobId, e.getMessage());
        }
    }

    private static String verdictZh(String verdict) {
        if ("confirmed".equals(verdict)) {
            return "确认漏洞";
        }
        if ("rejected".equals(verdict)) {
            return "不是漏洞";
        }
        if ("review".equals(verdict)) {
            return "需人工复核";
        }
        if ("skipped".equals(verdict)) {
            return "跳过";
        }
        return "失败";
    }

    /** 结论对应的计数器加一 / 减一；减到 0 为止（没记过的不减成负数）。 */
    private void count(String verdict, int delta) {
        AtomicInteger counter = counterOf(verdict);
        if (delta > 0) {
            counter.incrementAndGet();
        } else {
            counter.updateAndGet(current -> Math.max(0, current - 1));
        }
    }

    private AtomicInteger counterOf(String verdict) {
        if ("confirmed".equals(verdict)) {
            return confirmed;
        }
        if ("rejected".equals(verdict)) {
            return rejected;
        }
        if ("review".equals(verdict)) {
            return review;
        }
        if ("skipped".equals(verdict)) {
            return skipped;
        }
        return failed;
    }

    private static String auxiliaryName(String logicalId) {
        if ("project-intel".equals(logicalId)) {
            return "项目情报单元";
        }
        if (logicalId != null && logicalId.startsWith("flow:")) {
            return "业务流单元";
        }
        return logicalId;
    }
}
