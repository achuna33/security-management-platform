package com.codeaudit.code_audit_backend.eventbus;

/**
 * 事件订阅声明（微服务改造 M1）：一个流 + 一个处理器 = 一条订阅，
 * 由 {@link EventListenerContainer} 起后台消费循环。
 *
 * <p>实现为 Spring bean 即被自动收集；消费组名取
 * {@code audit.eventbus.consumer-group}，消费者名由容器按实例生成。
 * M1 消费切换（evt.scan.requested → scan-orchestrator）与各域事件入口
 * 均以实现本接口的方式接入。
 */
public interface EventSubscription {

    /** 订阅的 stream 名（= 事件类型，见 contracts/events/）。 */
    String getStream();

    /** 该流事件的业务处理器。 */
    EventConsumerHandler getHandler();
}
