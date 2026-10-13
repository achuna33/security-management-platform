package com.codeaudit.code_audit_backend.audit.ai;

import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.concurrent.Semaphore;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * 跨组件联动（chat-batch-quota-priority 一期验收·机制层）：
 * ChatModelCallGate.acquire/close ↔ AiAuditConcurrencyGovernor 交互夹逼。
 * 批量满载（信号量许可全占）时，chat 调用进入即把批量目标并发夹到 floor，
 * 租约关闭即恢复——正是线上事故「chat 排在批量后面 83 分钟」的机制级修复验证。
 */
class ChatGateGovernorIntegrationTest {

    @Test
    void gateAcquireClampsBatchAndLeaseCloseRestores() {
        AiAuditConcurrencyGovernor governor = new AiAuditConcurrencyGovernor(null, () -> 1_000_000L);
        governor.configureForTest(true, 2, 8, 4, 0.85, 0.70, 0.85, 2,
                false, 3, 180000L, 0.08, 0.40, 300000L);
        governor.configureInteractiveForTest(1, 600000L);
        Semaphore batchSemaphore = governor.onBatchStart(69L, "s1", 0);
        assertEquals(4, governor.currentConcurrency());

        // 模拟批量满载：4 个许可全部被在途缺陷审计占用
        batchSemaphore.acquireUninterruptibly(4);
        assertEquals(0, batchSemaphore.availablePermits());

        ChatModelCallGate gate = new ChatModelCallGate(2, 5);
        ReflectionTestUtils.setField(gate, "concurrencyGovernor", governor);

        // chat 模型调用进入：闸门名额立即可得（无需排队），批量档位被夹到 1
        ChatModelCallGate.Lease lease = gate.acquire("chat-agent-turn");
        assertEquals(1, gate.availablePermits());
        assertEquals(1, governor.currentConcurrency(), "chat 在途应把批量目标并发夹到 floor");
        // 缩容不中断在途：4 路在途继续跑完，账面许可 -3（新获取被阻塞，直至在途归还补齐差额）
        assertEquals(-3, batchSemaphore.availablePermits());

        // chat 调用结束：批量档位立即恢复快照（4），在途许可归还后再获取按新容量放行
        lease.close();
        assertEquals(4, governor.currentConcurrency());
        assertEquals(0, batchSemaphore.availablePermits(), "恢复容量 4 但 4 路在途未归还：账面 0");
        assertEquals(2, gate.availablePermits(), "租约关闭应同时释放闸门名额");
        batchSemaphore.release(4);
        assertEquals(4, batchSemaphore.availablePermits());
        governor.onBatchEnd();
    }

    @Test
    void thirdConcurrentChatTimesOutWithoutTouchingBatchLevelWhenFloorDisabled() {
        AiAuditConcurrencyGovernor governor = new AiAuditConcurrencyGovernor(null, () -> 1_000_000L);
        governor.configureForTest(true, 2, 8, 4, 0.85, 0.70, 0.85, 2,
                false, 3, 180000L, 0.08, 0.40, 300000L);
        governor.configureInteractiveForTest(0, 600000L); // 夹逼关闭：隔离验证闸门自身
        governor.onBatchStart(69L, "s1", 0);

        ChatModelCallGate gate = new ChatModelCallGate(2, 1);
        ReflectionTestUtils.setField(gate, "concurrencyGovernor", governor);
        ChatModelCallGate.Lease first = gate.acquire("c1");
        ChatModelCallGate.Lease second = gate.acquire("c2");
        boolean timedOut = false;
        try {
            gate.acquire("c3");
        } catch (ChatModelCallGate.GateTimeoutException expected) {
            timedOut = true;
        }
        org.junit.jupiter.api.Assertions.assertTrue(timedOut, "第 3 路并发 chat 应排队超时快失败");
        assertEquals(4, governor.currentConcurrency(), "floor=0 时闸门超时不得触碰批量档位");
        first.close();
        second.close();
        governor.onBatchEnd();
    }
}
