package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * 执行事件 SSE 广播器——按缺陷 id 维度维护订阅者，Agent 循环观测
 * （turn/tool/done）实时推送前端黑板（applyToolEvent 事件形状对齐）。
 * 轮询 /execution 快照保底，本通道只做增量实时；推送失败只摘除死连接。
 */
@Component
@Slf4j
public class ExecutionEventBroadcaster {

    /** 无订阅者也不至于内存堆积：订阅表按缺陷 id 隔离，断连即摘。 */
    private final Map<Long, CopyOnWriteArrayList<SseEmitter>> byDefect = new ConcurrentHashMap<Long, CopyOnWriteArrayList<SseEmitter>>();

    public SseEmitter subscribe(Long defectId) {
        SseEmitter emitter = new SseEmitter(0L);
        CopyOnWriteArrayList<SseEmitter> list =
                byDefect.computeIfAbsent(defectId, k -> new CopyOnWriteArrayList<SseEmitter>());
        list.add(emitter);
        emitter.onCompletion(() -> list.remove(emitter));
        emitter.onTimeout(() -> list.remove(emitter));
        emitter.onError(e -> list.remove(emitter));
        try {
            emitter.send(SseEmitter.event().name("hello").data("{\"defectId\":" + defectId + "}"));
        } catch (IOException e) {
            list.remove(emitter);
        }
        return emitter;
    }

    public boolean hasSubscribers(Long defectId) {
        List<SseEmitter> list = byDefect.get(defectId);
        return list != null && !list.isEmpty();
    }

    /** 推送一帧执行事件；任何失败摘除该连接，不影响审计主流程。 */
    public void broadcast(Long defectId, String eventName, Map<String, Object> payload) {
        if (defectId == null) {
            return;
        }
        List<SseEmitter> list = byDefect.get(defectId);
        if (list == null || list.isEmpty()) {
            return;
        }
        for (SseEmitter emitter : new ArrayList<SseEmitter>(list)) {
            try {
                emitter.send(SseEmitter.event().name(eventName).data(payload));
            } catch (Exception e) {
                list.remove(emitter);
            }
        }
    }
}
