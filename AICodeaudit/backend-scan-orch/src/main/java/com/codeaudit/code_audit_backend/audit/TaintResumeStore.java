package com.codeaudit.code_audit_backend.audit;

import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.util.concurrent.ConcurrentHashMap;

/**
 * J-03：按项目 + sink 模式保存污点查询游标，下次扫描从 skip 续扫。
 * 完整页（cursor=null）清除该键。
 */
@Component
public class TaintResumeStore {

    private final ConcurrentHashMap<String, Integer> sinkSkipByKey = new ConcurrentHashMap<String, Integer>();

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
