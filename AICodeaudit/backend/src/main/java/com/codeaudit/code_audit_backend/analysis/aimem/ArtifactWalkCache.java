package com.codeaudit.code_audit_backend.analysis.aimem;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Per-scan replay cache for {@link PiAgentTools} archive traversal.  The
 * artifact is immutable for the lifetime of a PiAgentTools instance, so one
 * fully recorded walk can serve every later grep/find call without re-opening
 * or re-inflating any archive.
 *
 * <p>Only members at or below {@link #MAX_CACHED_MEMBER_BYTES} are held, under
 * a total byte budget; larger members are re-read individually on replay
 * (bounded by {@link #MAX_REPLAY_MISSES} after which the replay falls back to
 * a full re-walk).  A walk that ended truncated or failed never becomes
 * replayable: a partial inventory must not be served as complete.
 */
final class ArtifactWalkCache {

    /** Members above this size are re-read on replay instead of cached. */
    private static final int MAX_CACHED_MEMBER_BYTES = 512 * 1024;
    /** Ceiling on memoized class constant pools (entries, not bytes). */
    private static final int MAX_CONSTANT_ENTRIES = 20000;
    /**
     * When more members than this need an individual re-read during one
     * replay, the caller is told to fall back to a sequential full walk: one
     * archive sweep beats opening the outer zip once per large member.
     */
    private static final int MAX_REPLAY_MISSES = 128;

    private final long byteBudget;

    /** Visited member paths in traversal order (flattened, with !/ nesting). */
    private final List<String> paths = new ArrayList<String>();
    private final Map<String, byte[]> smallBytes = new HashMap<String, byte[]>();
    private final Map<String, List<String>> classConstants = new HashMap<String, List<String>>();
    private boolean built;
    private boolean withContent;
    private long cachedBytes;

    ArtifactWalkCache(long byteBudget) {
        this.byteBudget = Math.max(0, byteBudget);
    }

    boolean replayable(boolean contentRequired) {
        return byteBudget > 0 && built && (!contentRequired || withContent);
    }

    List<String> paths() {
        return paths;
    }

    byte[] cachedBytes(String relative) {
        return smallBytes.get(relative);
    }

    void beginFill() {
        paths.clear();
        smallBytes.clear();
        classConstants.clear();
        cachedBytes = 0;
    }

    void record(String relative, byte[] bytes, boolean contentRequired) {
        paths.add(relative);
        if (!contentRequired || bytes == null || bytes.length == 0
                || bytes.length > MAX_CACHED_MEMBER_BYTES
                || cachedBytes + bytes.length > byteBudget) {
            return;
        }
        smallBytes.put(relative, bytes);
        cachedBytes += bytes.length;
    }

    void endFill(boolean withContent, boolean complete) {
        if (!complete) {
            return;
        }
        built = true;
        this.withContent = this.withContent || withContent;
    }

    boolean missBudgetExceeded(int misses) {
        return misses > MAX_REPLAY_MISSES;
    }

    /** Memoized constant-pool strings so repeated greps parse a class once. */
    List<String> classConstants(String relative, byte[] bytes) {
        List<String> cached = classConstants.get(relative);
        if (cached != null) {
            return cached;
        }
        List<String> parsed = AiMemSourceInventory.extractClassUtf8(bytes, true);
        if (classConstants.size() < MAX_CONSTANT_ENTRIES) {
            classConstants.put(relative, parsed);
        }
        return parsed;
    }

    int cachedMemberCount() {
        return smallBytes.size();
    }
}
