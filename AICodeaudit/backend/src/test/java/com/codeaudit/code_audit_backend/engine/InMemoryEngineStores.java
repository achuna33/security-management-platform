package com.codeaudit.code_audit_backend.engine;

import com.codeaudit.code_audit_backend.model.EngineInstance;
import com.codeaudit.code_audit_backend.model.EngineInstanceEvent;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

final class InMemoryEngineInstanceStore implements EngineInstanceStore {

    private final List<EngineInstance> rows = new ArrayList<EngineInstance>();
    private final AtomicLong ids = new AtomicLong(1L);

    @Override
    public synchronized EngineInstance findByEngineCodeAndInstanceKey(String engineCode, String instanceKey) {
        for (EngineInstance row : rows) {
            if (engineCode.equals(row.getEngineCode()) && instanceKey.equals(row.getInstanceKey())) {
                return row;
            }
        }
        return null;
    }

    @Override
    public synchronized EngineInstance save(EngineInstance instance) {
        if (instance.getId() == null) {
            instance.setId(ids.getAndIncrement());
            rows.add(instance);
        }
        return instance;
    }

    @Override
    public synchronized void delete(EngineInstance instance) {
        java.util.Iterator<EngineInstance> it = rows.iterator();
        while (it.hasNext()) {
            EngineInstance row = it.next();
            if (instance.getId() != null && instance.getId().equals(row.getId())) {
                it.remove();
                return;
            }
        }
    }

    @Override
    public synchronized List<EngineInstance> findAll() {
        return new ArrayList<EngineInstance>(rows);
    }

    @Override
    public synchronized List<EngineInstance> findOnlineWithHeartbeatBefore(Instant cutoff) {
        List<EngineInstance> out = new ArrayList<EngineInstance>();
        for (EngineInstance row : rows) {
            if (EngineInstance.STATUS_ONLINE.equals(row.getStatus())
                    && row.getLastHeartbeatAt() != null
                    && row.getLastHeartbeatAt().isBefore(cutoff)) {
                out.add(row);
            }
        }
        return out;
    }

    @Override
    public synchronized int markOfflineIfStillOnlineAndStale(Long id, Instant cutoff, String reason, Instant now) {
        for (EngineInstance row : rows) {
            if (id.equals(row.getId())
                    && EngineInstance.STATUS_ONLINE.equals(row.getStatus())
                    && row.getLastHeartbeatAt() != null
                    && row.getLastHeartbeatAt().isBefore(cutoff)) {
                row.setStatus(EngineInstance.STATUS_OFFLINE);
                row.setOfflineReason(reason);
                row.setLastOfflineAt(now);
                return 1;
            }
        }
        return 0;
    }
}

final class InMemoryEngineInstanceEventStore implements EngineInstanceEventStore {

    private final List<EngineInstanceEvent> rows = new ArrayList<EngineInstanceEvent>();
    private final AtomicLong ids = new AtomicLong(1L);

    @Override
    public synchronized EngineInstanceEvent save(EngineInstanceEvent event) {
        if (event.getId() == null) {
            event.setId(ids.getAndIncrement());
        }
        rows.add(event);
        return event;
    }

    @Override
    public synchronized List<EngineInstanceEvent> findRecent(String engineCode, int limit) {
        List<EngineInstanceEvent> copy = new ArrayList<EngineInstanceEvent>();
        for (EngineInstanceEvent event : rows) {
            if (engineCode == null || engineCode.isEmpty() || engineCode.equals(event.getEngineCode())) {
                copy.add(event);
            }
        }
        Collections.sort(copy, new Comparator<EngineInstanceEvent>() {
            @Override
            public int compare(EngineInstanceEvent a, EngineInstanceEvent b) {
                int c = b.getOccurredAt().compareTo(a.getOccurredAt());
                if (c != 0) {
                    return c;
                }
                return Long.compare(b.getId(), a.getId());
            }
        });
        if (copy.size() > limit) {
            return copy.subList(0, limit);
        }
        return copy;
    }

    @Override
    public synchronized long count() {
        return rows.size();
    }

    @Override
    public synchronized int deleteOlderThan(Instant cutoff) {
        int removed = 0;
        java.util.Iterator<EngineInstanceEvent> it = rows.iterator();
        while (it.hasNext()) {
            EngineInstanceEvent event = it.next();
            if (event.getOccurredAt().isBefore(cutoff)) {
                it.remove();
                removed++;
            }
        }
        return removed;
    }

    @Override
    public synchronized int deleteForInstance(String engineCode, String instanceKey) {
        int removed = 0;
        java.util.Iterator<EngineInstanceEvent> it = rows.iterator();
        while (it.hasNext()) {
            EngineInstanceEvent event = it.next();
            if (engineCode.equals(event.getEngineCode()) && instanceKey.equals(event.getInstanceKey())) {
                it.remove();
                removed++;
            }
        }
        return removed;
    }
}

final class MutableClock extends java.time.Clock {
    private java.time.Instant instant;
    private final java.time.ZoneId zone = java.time.ZoneOffset.UTC;

    MutableClock(java.time.Instant instant) {
        this.instant = instant;
    }

    void set(java.time.Instant next) {
        this.instant = next;
    }

    void plusSeconds(long seconds) {
        this.instant = this.instant.plusSeconds(seconds);
    }

    @Override
    public java.time.ZoneId getZone() {
        return zone;
    }

    @Override
    public java.time.Clock withZone(java.time.ZoneId zone) {
        return this;
    }

    @Override
    public java.time.Instant instant() {
        return instant;
    }
}

final class ReachableProbe implements EngineHealthProbe {
    private boolean reachable;

    ReachableProbe(boolean reachable) {
        this.reachable = reachable;
    }

    void setReachable(boolean reachable) {
        this.reachable = reachable;
    }

    @Override
    public boolean isReachable(String advertisedUrl) {
        return reachable;
    }
}
