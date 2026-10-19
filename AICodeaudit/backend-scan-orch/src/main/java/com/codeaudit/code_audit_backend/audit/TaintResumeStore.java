package com.codeaudit.code_audit_backend.audit;

import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.util.concurrent.ConcurrentHashMap;

/**
 * J-03：按项目 + sink 模式保存污点查询游标，下次扫描从 skip 续扫。
 * 完整页（cursor=null）清除该键。
 * 重扫（overwrite/全量）必须调用 {@link #clearForProject(int)} 清零：续扫游标只在
 * "同一制品的增量续扫"语义下有效，制品已变更/全量重扫时旧游标会让前 N 个 Sink
 * 永远不再分析（漏检）。
 */
@Component
public class TaintResumeStore {

    private final ConcurrentHashMap<String, Integer> sinkSkipByKey = new ConcurrentHashMap<String, Integer>();

    /** 清零项目全部续扫游标（重扫/制品变更时调用），返回清除条数。 */
    public int clearForProject(int projectId) {
        String prefix = projectId + ":";
        int removed = 0;
        for (String storeKey : sinkSkipByKey.keySet()) {
            if (storeKey.startsWith(prefix)) {
                sinkSkipByKey.remove(storeKey);
                removed++;
            }
        }
        return removed;
    }

    public TaintQueryResumeCursor load(int projectId, String sinkPattern) {
        Integer skip = sinkSkipByKey.get(key(projectId, sinkPattern));
        if (skip == null || skip.intValue() <= 0) {
            return TaintQueryResumeCursor.start();
        }
        return new TaintQueryResumeCursor(skip.intValue());
    }

    public void save(int projectId, String sinkPattern, TaintQueryResumeCursor next) {
        String storeKey = key(projectId, sinkPattern);
        if (next == null) {
            sinkSkipByKey.remove(storeKey);
            return;
        }
        sinkSkipByKey.put(storeKey, Integer.valueOf(next.getSinkSkip()));
    }

    public int peekSkip(int projectId, String sinkPattern) {
        Integer skip = sinkSkipByKey.get(key(projectId, sinkPattern));
        return skip == null ? 0 : skip.intValue();
    }

    static String key(int projectId, String sinkPattern) {
        String pattern = StringUtils.hasText(sinkPattern) ? sinkPattern.trim() : "";
        return projectId + ":" + pattern;
    }
}
