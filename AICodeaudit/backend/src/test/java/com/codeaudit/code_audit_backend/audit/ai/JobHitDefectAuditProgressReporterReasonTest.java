package com.codeaudit.code_audit_backend.audit.ai;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.model.AiAuditBatchJob;
import com.codeaudit.code_audit_backend.repository.AiAuditBatchJobRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.BeanUtils;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * 批次 failed 收尾的未完成原因（{@code reason}）要随 resultSummary 落库：任务订阅与事后回放
 * 都把 resultSummary 原样当 audit_done 负载下发，页面从那里读原因。精简摘要（明细超长时
 * 丢 defects）同样要留下原因与状态。
 */
class JobHitDefectAuditProgressReporterReasonTest {

    /** 单行存储：findById 给副本、save 写回副本（模拟逐次独立事务）。 */
    private static final class JobStore {
        private AiAuditBatchJob row = new AiAuditBatchJob();

        AiAuditBatchJob row() {
            return row;
        }

        AiAuditBatchJobRepository repo() {
            AiAuditBatchJobRepository repo = mock(AiAuditBatchJobRepository.class);
            when(repo.findById(any())).thenAnswer(inv -> Optional.of(copy(row)));
            doAnswer(inv -> {
                row = copy(inv.getArgument(0));
                return inv.getArgument(0);
            }).when(repo).save(any(AiAuditBatchJob.class));
            return repo;
        }

        private static AiAuditBatchJob copy(AiAuditBatchJob src) {
            AiAuditBatchJob dst = new AiAuditBatchJob();
            BeanUtils.copyProperties(src, dst);
            return dst;
        }
    }

    private static JobHitDefectAuditProgressReporter reporter(JobStore store) {
        return new JobHitDefectAuditProgressReporter(77L, store.repo(), new AtomicBoolean(false));
    }

    @Test
    void incompleteReasonIsPersistedWithTheResultSummary() {
        JobStore store = new JobStore();
        reporter(store).onDone(HitDefectAuditBatchResult.builder().sessionId("s1").total(2).processed(2)
                .status("failed").reason("本批有 1 个必检项未完成审计").build());

        assertEquals(AiAuditBatchJob.JobStatus.failed, store.row().getStatus());
        JSONObject summary = JSON.parseObject(store.row().getResultSummary());
        assertEquals("failed", summary.getString("status"));
        assertEquals("本批有 1 个必检项未完成审计", summary.getString("reason"));
    }

    @Test
    void incompleteReasonSurvivesTheSlimSummary() {
        // 明细超过摘要上限（100 万字符）：走精简摘要，defects 被丢弃
        List<Map<String, Object>> defects = new ArrayList<Map<String, Object>>();
        StringBuilder blob = new StringBuilder();
        for (int i = 0; i < 1000; i++) {
            blob.append('x');
        }
        for (int i = 0; i < 1200; i++) {
            Map<String, Object> detail = new HashMap<String, Object>();
            detail.put("aiAuditResult", blob.toString());
            defects.add(detail);
        }
        JobStore store = new JobStore();
        reporter(store).onDone(HitDefectAuditBatchResult.builder().sessionId("s1").total(1200).processed(1200)
                .defects(defects).status("failed").reason("本批有 1 个必检项未完成审计").build());

        JSONObject summary = JSON.parseObject(store.row().getResultSummary());
        assertEquals(Boolean.TRUE, summary.getBoolean("defectsDropped"), "这个用例必须走到精简摘要");
        assertNull(summary.get("defects"));
        assertEquals("failed", summary.getString("status"));
        assertEquals("本批有 1 个必检项未完成审计", summary.getString("reason"));
        assertEquals(1200, summary.getIntValue("processed"));
    }

    @Test
    void normalCompletionSummaryHasNoReason() {
        JobStore store = new JobStore();
        reporter(store).onDone(HitDefectAuditBatchResult.builder().sessionId("s1").total(1).processed(1)
                .status("done").build());

        assertEquals(AiAuditBatchJob.JobStatus.success, store.row().getStatus());
        assertTrue(!store.row().getResultSummary().contains("\"reason\""),
                "正常收尾的摘要不多出字段：" + store.row().getResultSummary());
    }
}
