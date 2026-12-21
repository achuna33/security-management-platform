package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.audit.ai.AiChatSessionService;
import com.codeaudit.code_audit_backend.entity.AiChatSession;
import com.codeaudit.code_audit_backend.model.EntryPatrolJob;
import com.codeaudit.code_audit_backend.repository.EntryPatrolJobRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 任务行的五类计数只数入口、每个入口只记一次（2026-12-21 巡检完成卡对不上总数）：
 * 作业 184 入口 140，卡片上 23 + 9 + 109 + 2 = 143——多出的 3 是项目情报单元 1 个 + 补跑成功后没撤回的
 * 失败 2 个；作业 185 入口 165，跳过 165 + 控制完备 1 = 166，多出的 1 也是情报单元。
 */
class JobEntryPatrolProgressReporterCountTest {

    private EntryPatrolJobRepository jobRepository;
    private AiChatSessionService sessionService;
    private AiChatSession session;
    private EntryPatrolJob job;
    private JobEntryPatrolProgressReporter reporter;

    @BeforeEach
    void setUp() {
        jobRepository = mock(EntryPatrolJobRepository.class);
        sessionService = mock(AiChatSessionService.class);
        session = mock(AiChatSession.class);
        job = new EntryPatrolJob();
        job.setId(184L);
        job.setStatus(EntryPatrolJob.JobStatus.running);
        when(jobRepository.findById(184L)).thenReturn(Optional.of(job));
        when(jobRepository.save(any(EntryPatrolJob.class))).thenAnswer(invocation -> invocation.getArgument(0));
        reporter = new JobEntryPatrolProgressReporter(184L, jobRepository, new AtomicBoolean(false),
                sessionService, session);
    }

    @Test
    void 项目情报单元_会话里留一行但不进入口的五类计数() {
        reporter.onEntryDone("Order@Delete", "rejected", null);
        reporter.onAuxiliaryUnitDone("project-intel", "rejected", "INTEL: CVE 定位: confirmed=0 review=0");

        reporter.onComplete("{\"total\":2}");

        assertEquals(1, job.getRejectedCount(), "控制完备只有入口那 1 条");
        assertEquals(0, job.getConfirmedCount());
        assertEquals(0, job.getReviewCount());
        assertEquals(0, job.getSkippedCount());
        assertEquals(0, job.getFailedCount());
        // 收尾还会写一行「批次完成」；逐单元的行排在前面
        List<String> lines = sessionLines(3);
        assertTrue(lines.get(1).contains("[不是漏洞] 项目情报单元 — INTEL: CVE 定位: confirmed=0 review=0"),
                "会话里仍能看到情报单元的结论");
    }

    @Test
    void 业务流单元同样不计入口() {
        reporter.onAuxiliaryUnitDone("flow:abc", "confirmed", "FLOW: 订单可越权");
        reporter.onAuxiliaryUnitDone("flow:def", "skipped", "FLOW_DISPATCH_LIMIT");

        reporter.onComplete("{\"total\":0}");

        assertEquals(0, job.getConfirmedCount());
        assertEquals(0, job.getSkippedCount());
        List<String> lines = sessionLines(3);
        assertTrue(lines.get(0).startsWith("[确认漏洞] 业务流单元 — FLOW: 订单可越权"));
        assertTrue(lines.get(1).startsWith("[跳过] 业务流单元 — FLOW_DISPATCH_LIMIT"));
    }

    @Test
    void 补跑成功_撤回首轮的失败再记新结论() {
        reporter.onEntryDone("Rule@add", "failed", "无返回");
        reporter.onEntryDone("Ajax@area", "review", null);
        reporter.onEntryRedone("Rule@add", "failed", "rejected", "补跑: 不是漏洞");

        reporter.onComplete("{\"total\":2}");

        assertEquals(0, job.getFailedCount(), "补跑成功的入口不再算失败");
        assertEquals(1, job.getRejectedCount());
        assertEquals(1, job.getReviewCount());
        assertEquals(2, job.getConfirmedCount() + job.getRejectedCount() + job.getReviewCount()
                + job.getSkippedCount() + job.getFailedCount(), "五类之和 = 入口数");
        List<String> lines = sessionLines(4);
        assertEquals("[不是漏洞] Rule@add — 补跑: 不是漏洞", lines.get(2), "会话里的补跑一行文案不变");
    }

    @Test
    void 没记过失败就收到补跑_失败数不减成负数() {
        reporter.onEntryRedone("Rule@add", "failed", "rejected", "补跑: 不是漏洞");

        reporter.onComplete("{\"total\":1}");

        assertEquals(0, job.getFailedCount());
        assertEquals(1, job.getRejectedCount());
    }

    @Test
    void 情报单元与补跑合起来_对应作业184的真实事件顺序() {
        // 140 个入口：23 确认、108 控制完备、9 需复核；其中 2 个首轮失败后补跑成功
        reporter.onAuxiliaryUnitDone("project-intel", "rejected", "INTEL: CVE 定位: confirmed=0 review=0");
        for (int i = 0; i < 23; i++) {
            reporter.onEntryDone("c" + i, "confirmed", null);
        }
        for (int i = 0; i < 106; i++) {
            reporter.onEntryDone("r" + i, "rejected", null);
        }
        for (int i = 0; i < 9; i++) {
            reporter.onEntryDone("v" + i, "review", null);
        }
        for (int i = 0; i < 2; i++) {
            reporter.onEntryDone("x" + i, "failed", "无返回");
            reporter.onEntryRedone("x" + i, "failed", "rejected", "补跑: 不是漏洞");
        }

        reporter.onComplete("{\"total\":140}");

        assertEquals(23, job.getConfirmedCount());
        assertEquals(108, job.getRejectedCount());
        assertEquals(9, job.getReviewCount());
        assertEquals(0, job.getFailedCount());
        assertEquals(140, job.getConfirmedCount() + job.getRejectedCount() + job.getReviewCount()
                + job.getSkippedCount() + job.getFailedCount(), "五类之和等于入口总数 140");
    }

    /** 接口的默认实现：只按一次新的完成事件转发（只累加的实现方行为不变）。 */
    @Test
    void 接口默认实现把两个新回调都转发给onEntryDone() {
        List<String> events = new java.util.ArrayList<String>();
        EntryPatrolOrchestrator.ProgressReporter plain = new EntryPatrolOrchestrator.ProgressReporter() {
            @Override
            public void onStart(int total) {
            }

            @Override
            public void onEntryDone(String logicalId, String verdict, String detail) {
                events.add(logicalId + ":" + verdict + ":" + detail);
            }

            @Override
            public void onProgress(int processed, int total) {
            }

            @Override
            public void onError(String message) {
            }

            @Override
            public void onComplete(String summaryJson) {
            }
        };

        plain.onEntryRedone("a#1", "failed", "review", "补跑: x");
        plain.onAuxiliaryUnitDone("project-intel", "rejected", "INTEL: y");

        assertEquals(java.util.Arrays.asList("a#1:review:补跑: x", "project-intel:rejected:INTEL: y"), events);
    }

    /** 会话里写入的全部行（含收尾那一行「批次完成」）。 */
    private List<String> sessionLines(int expected) {
        ArgumentCaptor<String> lines = ArgumentCaptor.forClass(String.class);
        verify(sessionService, org.mockito.Mockito.times(expected))
                .persistMessage(eq(session), eq("assistant"), eq("batch_event"), lines.capture(), isNull());
        return lines.getAllValues();
    }
}
