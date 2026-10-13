package com.codeaudit.code_audit_backend.audit.ai;

import org.junit.jupiter.api.Test;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 交互 chat 模型调用闸门：并发上限、排队超时快失败、租约幂等释放。
 * （排队事件 CHAT_CALL_QUEUED 的记录路径在服务缺席时静默跳过，一并覆盖。）
 */
class ChatModelCallGateTest {

    @Test
    void thirdCallTimesOutWhenPermitsExhausted() {
        ChatModelCallGate gate = new ChatModelCallGate(2, 1);
        ChatModelCallGate.Lease first = gate.acquire("t1");
        ChatModelCallGate.Lease second = gate.acquire("t2");
        assertEquals(0, gate.availablePermits());
        long start = System.currentTimeMillis();
        ChatModelCallGate.GateTimeoutException ex = assertThrows(
                ChatModelCallGate.GateTimeoutException.class, () -> gate.acquire("t3"));
        assertTrue(System.currentTimeMillis() - start >= 900, "应等待排队超时时长后再失败");
        assertTrue(ex.getMessage().contains("排队超时"), "异常消息应面向用户: " + ex.getMessage());
        first.close();
        second.close();
        assertEquals(2, gate.availablePermits());
    }

    @Test
    void releaseAllowsNextAcquireImmediately() {
        ChatModelCallGate gate = new ChatModelCallGate(1, 5);
        ChatModelCallGate.Lease lease = gate.acquire("t1");
        lease.close();
        // 名额已回收，立即获取成功（不走排队超时分支）
        ChatModelCallGate.Lease next = gate.acquire("t2");
        assertNotNull(next);
        next.close();
    }

    @Test
    void leaseCloseIsIdempotent() {
        ChatModelCallGate gate = new ChatModelCallGate(1, 1);
        ChatModelCallGate.Lease lease = gate.acquire("t1");
        lease.close();
        lease.close();
        lease.close();
        // 幂等：重复 close 不得多还名额（否则下一次 acquire 后 available 会虚高）
        assertEquals(1, gate.availablePermits());
    }

    @Test
    void queuedAcquireSucceedsAfterPermitFreed() throws Exception {
        ChatModelCallGate gate = new ChatModelCallGate(1, 10);
        ChatModelCallGate.Lease holder = gate.acquire("holder");
        AtomicReference<ChatModelCallGate.Lease> queued = new AtomicReference<>();
        CountDownLatch done = new CountDownLatch(1);
        Thread waiter = new Thread(() -> {
            try {
                queued.set(gate.acquire("queued"));
            } finally {
                done.countDown();
            }
        });
        waiter.start();
        Thread.sleep(1200); // 让 waiter 进入排队（waitMs 将 > 1s，触发排队事件路径——服务缺席静默）
        holder.close();     // 释放后 waiter 应获得名额
        assertTrue(done.await(3, TimeUnit.SECONDS), "排队方应在名额释放后立即获得");
        assertNotNull(queued.get());
        queued.get().close();
        // GateTimeoutException 在线程内的场景已由第一个用例覆盖
    }

    @Test
    void minOnePermitAndTimeoutAreSanitized() {
        // 非法配置收敛：0 并发 → 1；0 超时 → 1s（不抛异常、不空转）
        ChatModelCallGate gate = new ChatModelCallGate(0, 0);
        assertEquals(1, gate.availablePermits());
        ChatModelCallGate.Lease lease = gate.acquire("t1");
        long start = System.currentTimeMillis();
        assertThrows(ChatModelCallGate.GateTimeoutException.class, () -> gate.acquire("t2"));
        assertTrue(System.currentTimeMillis() - start < 3000, "0 超时配置应收敛为 1s 左右");
        lease.close();
    }
}
