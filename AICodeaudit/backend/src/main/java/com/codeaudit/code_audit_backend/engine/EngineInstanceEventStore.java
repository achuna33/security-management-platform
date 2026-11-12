package com.codeaudit.code_audit_backend.engine;

import com.codeaudit.code_audit_backend.model.EngineInstanceEvent;

import java.time.Instant;
import java.util.List;

public interface EngineInstanceEventStore {

    EngineInstanceEvent save(EngineInstanceEvent event);

    List<EngineInstanceEvent> findRecent(String engineCode, int limit);

    long count();

    int deleteOlderThan(Instant cutoff);

    /** 删除某实例的全部事件（离线记录清理时连带删除）。 */
    int deleteForInstance(String engineCode, String instanceKey);
}
