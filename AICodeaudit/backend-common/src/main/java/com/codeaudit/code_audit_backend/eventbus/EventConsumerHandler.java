package com.codeaudit.code_audit_backend.eventbus;

import com.codeaudit.common.event.EventEnvelope;

/**
 * 事件消费者处理器（微服务改造 M0）：按事件类型注册，M1 起由各业务域实现。
 */
public interface EventConsumerHandler {

    /**
     * 处理一条已通过 eventId 去重的事件。
     *
     * @throws Exception 处理失败时抛出；失败消息不 ACK，由 Redis Streams pending 机制重投。
     */
    void handle(EventEnvelope envelope) throws Exception;
}
