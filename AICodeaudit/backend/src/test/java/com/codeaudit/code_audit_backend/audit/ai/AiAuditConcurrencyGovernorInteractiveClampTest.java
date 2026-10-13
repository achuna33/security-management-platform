package com.codeaudit.code_audit_backend.audit.ai;

import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;

import java.util.concurrent.Semaphore;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

/**
 * 交互夹逼（chat-batch-quota-priority §4.1）：chat 模型调用在途时批量目标并发夹到 floor，
 * 结束恢复快照档位；AIMD 在夹逼期间不越上限；泄漏的 start 由超时衰减兜底。
 */
class AiAuditConcurrencyGovernorInteractiveClampTest {

    /** 固定环境样本 + 假时钟（min=2 max=8 initial=4，AIMD 决策确定性验证）。 */
    private static final class FixedEnvGovernor extends AiAuditConcurrencyGovernor {
        private volatile EnvSample sample = new EnvSample(0.10, 0.10);
        private final AtomicLong fakeClock;

        static FixedEnvGovernor create(long clockBase) {
            return new FixedEnvGovernor(new AtomicLong(clockBase));
        }

        private FixedEnvGovernor(AtomicLong clock) {
            super(null, clock::get);
            this.fakeClock = clock;
            configureForTest(true, 2, 8, 4, 0.85, 0.70, 0.85, 2,
                    false, 3, 180000L, 0.08, 0.40, 300000L);
            configureInteractiveForTest(1, 600000L);
        }

        void advance(long ms) {
            fakeClock.addAndGet(ms);
        }

        @Override
        protected EnvSample sampleEnvironment() {
            return sample;
        }
    }

    @Test
    void interactiveCallClampsBatchToFloorAndRestoresSnapshot() {
        FixedEnvGovernor governor = FixedEnvGovernor.create(1_000_000L);
        Semaphore semaphore = governor.onBatchStart(69L, "s1", 0);
        assertEquals(4, governor.currentConcurrency());
        assertEquals(4, semaphore.availablePermits());

        governor.onInteractiveCallStart();
        assertEquals(1, governor.currentConcurrency(), "首个 chat 调用应把批量夹到 floor=1");
        assertEquals(1, semaphore.availablePermits(), "信号量容量应缩到 1");

        governor.onInteractiveCallEnd();
        assertEquals(4, governor.currentConcurrency(), "chat 结束应恢复夹逼前档位快照");
        assertEquals(4, semaphore.availablePermits());
        governor.onBatchEnd();
    }

    @Test
    void floorZeroDisablesClamp() {
        FixedEnvGovernor governor = FixedEnvGovernor.create(1_000_000L);
        governor.configureInteractiveForTest(0, 600000L);
        governor.onBatchStart(69L, "s1", 0);
        governor.onInteractiveCallStart();
        assertEquals(4, governor.currentConcurrency(), "floor=0 应完全旁路夹逼");
        governor.onInteractiveCallEnd();
        assertEquals(4, governor.currentConcurrency());
        governor.onBatchEnd();
    }

    @Test
    void multipleInteractiveCallsClampOnceAndRestoreOnLastEnd() {
        FixedEnvGovernor governor = FixedEnvGovernor.create(1_000_000L);
        governor.onBatchStart(69L, "s1", 0);
        governor.onInteractiveCallStart();
        governor.onInteractiveCallStart(); // 第二路 chat：仍在途，不重复夹逼
        assertEquals(1, governor.currentConcurrency());
        governor.onInteractiveCallEnd();
        assertEquals(1, governor.currentConcurrency(), "仍有 chat 在途，不得提前恢复");
        governor.onInteractiveCallEnd();
        assertEquals(4, governor.currentConcurrency(), "最后一个 end 恢复快照档");
        governor.onBatchEnd();
    }

    @Test
    void aimdDoesNotGrowBeyondFloorWhileInteractiveActive() {
        FixedEnvGovernor governor = FixedEnvGovernor.create(1_000_000L);
        governor.onBatchStart(69L, "s1", 0);
        governor.onInteractiveCallStart();
        assertEquals(1, governor.currentConcurrency());
        // 健康样本连续评估（healthyStreakToGrow=2）：夹逼期间不得越 floor
        governor.evaluate();
        governor.evaluate();
        governor.evaluate();
        assertEquals(1, governor.currentConcurrency(), "夹逼期间 AIMD 不得加档");
        governor.onInteractiveCallEnd();
        assertEquals(4, governor.currentConcurrency());
        // 恢复后 AIMD 正常运作（可继续探测加档）
        governor.evaluate();
        governor.evaluate();
        assertTrue(governor.currentConcurrency() >= 4, "恢复后 AIMD 不应降档");
        governor.onBatchEnd();
    }

    @Test
    void batchStartDuringInteractiveClampsInitialAndRestoresOnEnd() {
        FixedEnvGovernor governor = FixedEnvGovernor.create(1_000_000L);
        governor.onInteractiveCallStart(); // 无批量在跑：仅登记
        assertEquals(0, governor.currentConcurrency());
        Semaphore semaphore = governor.onBatchStart(69L, "s1", 0);
        assertEquals(1, governor.currentConcurrency(), "批量启动时交互已在途：初始档受夹逼");
        assertEquals(1, semaphore.availablePermits());
        governor.onInteractiveCallEnd();
        assertEquals(4, governor.currentConcurrency(), "交互结束恢复批次未夹逼初始档");
        governor.onBatchEnd();
    }

    @Test
    void stuckInteractiveCallDecaysAfterTimeout() {
        FixedEnvGovernor governor = FixedEnvGovernor.create(1_000_000L);
        governor.configureInteractiveForTest(1, 1000L);
        governor.onBatchStart(69L, "s1", 0);
        governor.onInteractiveCallStart();
        assertEquals(1, governor.currentConcurrency());
        governor.advance(2000L); // 超过衰减阈值仍未 end（泄漏场景）
        governor.evaluate();     // 任一评估点触发衰减 → 夹逼解除
        assertEquals(4, governor.currentConcurrency(), "泄漏的 start 应被超时衰减，夹逼解除");
        governor.onBatchEnd();
    }

    @Test
    void chatPriorityEventsRecordedForClampAndRestore() {
        AiAuditLogService logService = mock(AiAuditLogService.class);
        AtomicLong clock = new AtomicLong(1_000_000L);
        AiAuditConcurrencyGovernor governor = new AiAuditConcurrencyGovernor(logService, clock::get) {
            @Override
            protected EnvSample sampleEnvironment() {
                return new EnvSample(0.10, 0.10);
            }
        };
        governor.configureForTest(true, 2, 8, 4, 0.85, 0.70, 0.85, 2,
                false, 3, 180000L, 0.08, 0.40, 300000L);
        governor.configureInteractiveForTest(1, 600000L);
        governor.onBatchStart(69L, "s1", 0);

        governor.onInteractiveCallStart();
        governor.onInteractiveCallEnd();

        ArgumentCaptor<AiAuditLogRecord> captor = ArgumentCaptor.forClass(AiAuditLogRecord.class);
        verify(logService, times(2)).record(captor.capture());
        assertEquals("CONCURRENCY_ADJUSTED", captor.getAllValues().get(0).getEventType());
        assertEquals("CHAT_PRIORITY", String.valueOf(captor.getAllValues().get(0).getDetails().get("reason")));
        assertEquals("CONCURRENCY_ADJUSTED", captor.getAllValues().get(1).getEventType());
        assertEquals("CHAT_RESTORE", String.valueOf(captor.getAllValues().get(1).getDetails().get("reason")));
        verify(logService, times(2)).record(any(AiAuditLogRecord.class));
        governor.onBatchEnd();
    }
}
