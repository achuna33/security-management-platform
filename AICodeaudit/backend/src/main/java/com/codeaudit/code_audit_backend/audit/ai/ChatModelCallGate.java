package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * 交互 chat 模型调用统一闸门（chat-batch-quota-priority 方案 §4.2）：
 * <ul>
 *   <li>并发上限：全局最多 {@code ai.audit.chat.max-concurrent-calls} 路交互模型调用，
 *       多 chat（多标签页/多管理员）不打爆 Provider。</li>
 *   <li>排队超时：超过 {@code ai.audit.chat.queue-timeout-seconds} 仍拿不到名额 →
 *       {@link GateTimeoutException} 快失败，沿已加固的异常收口落库为友好错误
 *       （交互场景「快速明确的失败」优于「挂 20 分钟」）。</li>
 *   <li>可观测：排队超过 1s 记 AI_AUDIT {@code CHAT_CALL_QUEUED} 事件（waitMs/purpose）。</li>
 * </ul>
 * 接线点唯一：{@code SkillEngineInvoker} 在 chatModelScope=true 的调用处包裹
 * （completeTurn 的 chat Agent 循环 + stream 的单发 chat），批量/报告路径不受影响。
 * 内存语义（单实例部署），与并发治理器/取消注册表一致。
 */
@Component
@Slf4j
public class ChatModelCallGate {

    /** 排队超时：交互场景快失败（消息面向用户落库展示）。 */
    public static class GateTimeoutException extends RuntimeException {
        public GateTimeoutException(String message) {
            super(message);
        }
    }

    /** 名额租约：close() 幂等释放（try-with-resources / finally 均可）。 */
    public interface Lease extends AutoCloseable {
        @Override
        void close();
    }

    private final Semaphore permits;
    private final long queueTimeoutMs;

    /** 审计日志服务（缺席时排队事件静默跳过，闸门功能不受影响）。 */
    @Autowired(required = false)
    private AiAuditLogService aiAuditLogService;

    /** 并发治理器（缺席时无夹逼，闸门其余功能不受影响）。 */
    @Autowired(required = false)
    private AiAuditConcurrencyGovernor concurrencyGovernor;

    public ChatModelCallGate(
            @Value("${ai.audit.chat.max-concurrent-calls:2}") int maxConcurrentCalls,
            @Value("${ai.audit.chat.queue-timeout-seconds:30}") int queueTimeoutSeconds) {
        this.permits = new Semaphore(Math.max(1, maxConcurrentCalls));
        this.queueTimeoutMs = Math.max(1, queueTimeoutSeconds) * 1000L;
    }

    /**
     * 获取一个交互调用名额；超时抛 {@link GateTimeoutException}（调用方沿异常路径落库）。
     *
     * @param purpose 排队事件标注（如 chat-agent-turn / chat-single-shot）
     */
    public Lease acquire(String purpose) {
        long start = System.currentTimeMillis();
        boolean acquired = false;
        try {
            acquired = permits.tryAcquire(queueTimeoutMs, TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new GateTimeoutException("模型调用排队被中断，请重试");
        }
        if (!acquired) {
            throw new GateTimeoutException("模型调用排队超时（" + (queueTimeoutMs / 1000)
                    + " 秒）：交互请求已达并发上限且模型配额被占用，请稍后重试"
                    + (purpose != null ? "（" + purpose + "）" : ""));
        }
        long waitMs = System.currentTimeMillis() - start;
        if (waitMs > 1000) {
            recordQueued(purpose, waitMs);
        }
        // 在途登记 → 治理器交互夹逼（chat 让批量让位）；租约关闭时对称注销（含取消/异常路径）
        if (concurrencyGovernor != null) {
            concurrencyGovernor.onInteractiveCallStart();
        }
        final AtomicBoolean released = new AtomicBoolean(false);
        return () -> {
            if (released.compareAndSet(false, true)) {
                if (concurrencyGovernor != null) {
                    concurrencyGovernor.onInteractiveCallEnd();
                }
                permits.release();
            }
        };
    }

    /** 当前可用名额（监控/测试用）。 */
    public int availablePermits() {
        return permits.availablePermits();
    }

    private void recordQueued(String purpose, long waitMs) {
        if (aiAuditLogService == null) {
            return;
        }
        try {
            aiAuditLogService.record(com.codeaudit.code_audit_backend.audit.ai.AiAuditLogRecord.of(
                            com.codeaudit.code_audit_backend.audit.ai.AiAuditLogEventType.CHAT_CALL_QUEUED,
                            com.codeaudit.code_audit_backend.audit.ai.AiAuditLogEventType.STATUS_SUCCESS)
                    .scene("audit_chat")
                    .detail("waitMs", waitMs)
                    .detail("purpose", purpose == null ? "-" : purpose));
        } catch (Exception e) {
            log.debug("CHAT_CALL_QUEUED 事件记录失败（不影响闸门）: {}", e.getMessage());
        }
    }
}
