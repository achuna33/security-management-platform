package com.codeaudit.code_audit_backend.audit;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;

public final class SastCallChainQueryResult {

    private final List<Map<String, Object>> rows;
    private final boolean truncated;
    private final long matchingSinkCount;
    private final int rawPathCount;
    private final int returnedPathCount;
    private final int limit;
    private final int maxDepth;
    private final int sinkScanLimit;
    private final int analyzedSinkCount;
    private final int unanalyzedSinkCount;
    private final int analyzedPathCount;
    private final int unanalyzedPathCount;
    private final boolean timeoutTruncated;
    private final TaintQueryResumeCursor resumeCursor;

    public SastCallChainQueryResult(List<Map<String, Object>> rows,
                                    boolean truncated,
                                    long matchingSinkCount,
                                    int rawPathCount,
                                    int returnedPathCount,
                                    int limit,
                                    int maxDepth,
                                    int sinkScanLimit) {
        this(rows, truncated, matchingSinkCount, rawPathCount, returnedPathCount, limit, maxDepth, sinkScanLimit,
                inferAnalyzedSinks(truncated, matchingSinkCount, sinkScanLimit));
    }

    public SastCallChainQueryResult(List<Map<String, Object>> rows,
                                    boolean truncated,
                                    long matchingSinkCount,
                                    int rawPathCount,
                                    int returnedPathCount,
                                    int limit,
                                    int maxDepth,
                                    int sinkScanLimit,
                                    int analyzedSinkCount) {
        this(rows, truncated, matchingSinkCount, rawPathCount, returnedPathCount, limit, maxDepth, sinkScanLimit,
                analyzedSinkCount, false);
    }

    public SastCallChainQueryResult(List<Map<String, Object>> rows,
                                    boolean truncated,
                                    long matchingSinkCount,
                                    int rawPathCount,
                                    int returnedPathCount,
                                    int limit,
                                    int maxDepth,
                                    int sinkScanLimit,
                                    int analyzedSinkCount,
                                    boolean timeoutTruncated) {
        this.rows = rows == null
                ? Collections.<Map<String, Object>>emptyList()
                : Collections.unmodifiableList(new ArrayList<Map<String, Object>>(rows));
        this.truncated = truncated;
        this.timeoutTruncated = timeoutTruncated;
        this.matchingSinkCount = matchingSinkCount;
        this.rawPathCount = Math.max(0, rawPathCount);
        this.returnedPathCount = Math.max(0, returnedPathCount);
        this.limit = Math.max(1, limit);
        this.maxDepth = Math.max(1, maxDepth);
        this.sinkScanLimit = Math.max(1, sinkScanLimit);
        this.analyzedSinkCount = Math.max(0, analyzedSinkCount);
        this.unanalyzedSinkCount = unanalyzedCount(matchingSinkCount, this.analyzedSinkCount);
        this.analyzedPathCount = this.returnedPathCount;
        this.unanalyzedPathCount = truncated
                ? Math.max(0, this.rawPathCount - this.returnedPathCount)
                : 0;
        this.resumeCursor = truncated
                ? new TaintQueryResumeCursor(this.analyzedSinkCount)
                : null;
    }

    public SastCallChainQueryResult withResumeCursor(TaintQueryResumeCursor cursor) {
        return new SastCallChainQueryResult(
                rows, truncated, matchingSinkCount, rawPathCount, returnedPathCount,
                limit, maxDepth, sinkScanLimit, analyzedSinkCount, timeoutTruncated, cursor);
    }

    private SastCallChainQueryResult(List<Map<String, Object>> rows,
                                     boolean truncated,
                                     long matchingSinkCount,
                                     int rawPathCount,
                                     int returnedPathCount,
                                     int limit,
                                     int maxDepth,
                                     int sinkScanLimit,
                                     int analyzedSinkCount,
                                     boolean timeoutTruncated,
                                     TaintQueryResumeCursor resumeCursor) {
        this.rows = rows == null
                ? Collections.<Map<String, Object>>emptyList()
                : Collections.unmodifiableList(new ArrayList<Map<String, Object>>(rows));
        this.truncated = truncated;
        this.timeoutTruncated = timeoutTruncated;
        this.matchingSinkCount = matchingSinkCount;
        this.rawPathCount = Math.max(0, rawPathCount);
        this.returnedPathCount = Math.max(0, returnedPathCount);
        this.limit = Math.max(1, limit);
        this.maxDepth = Math.max(1, maxDepth);
        this.sinkScanLimit = Math.max(1, sinkScanLimit);
        this.analyzedSinkCount = Math.max(0, analyzedSinkCount);
        this.unanalyzedSinkCount = unanalyzedCount(matchingSinkCount, this.analyzedSinkCount);
        this.analyzedPathCount = this.returnedPathCount;
        this.unanalyzedPathCount = truncated
                ? Math.max(0, this.rawPathCount - this.returnedPathCount)
                : 0;
        this.resumeCursor = resumeCursor;
    }

    static int inferAnalyzedSinks(boolean truncated, long matchingSinkCount, int sinkScanLimit) {
        if (matchingSinkCount < 0) {
            return 0;
        }
        int matching = matchingSinkCount > Integer.MAX_VALUE
                ? Integer.MAX_VALUE
                : (int) matchingSinkCount;
        if (truncated) {
            return Math.min(matching, Math.max(1, sinkScanLimit));
        }
        return matching;
    }

    static int unanalyzedCount(long total, int analyzed) {
        if (total < 0) {
            return 0;
        }
        long remaining = total - Math.max(0, analyzed);
        if (remaining <= 0L) {
            return 0;
        }
        return remaining > Integer.MAX_VALUE ? Integer.MAX_VALUE : (int) remaining;
    }

    public List<Map<String, Object>> getRows() {
        return rows;
    }

    public boolean isTruncated() {
        return truncated;
    }

    public long getMatchingSinkCount() {
        return matchingSinkCount;
    }

    public int getRawPathCount() {
        return rawPathCount;
    }

    public int getReturnedPathCount() {
        return returnedPathCount;
    }

    public int getLimit() {
        return limit;
    }

    public int getMaxDepth() {
        return maxDepth;
    }

    public int getSinkScanLimit() {
        return sinkScanLimit;
    }

    public int getAnalyzedSinkCount() {
        return analyzedSinkCount;
    }

    public int getUnanalyzedSinkCount() {
        return unanalyzedSinkCount;
    }

    public int getAnalyzedPathCount() {
        return analyzedPathCount;
    }

    public int getUnanalyzedPathCount() {
        return unanalyzedPathCount;
    }

    /** true = 截断由查询级时间预算耗尽导致（TAINT_QUERY_TIMEOUT），false = 数量/深度上限（TAINT_QUERY_TRUNCATED）。 */
    public boolean isTimeoutTruncated() {
        return timeoutTruncated;
    }

    /**
     * Next sink-page skip when truncated; {@code null} when the query finished.
     * Empty rows plus a resume cursor is PARTIAL, never a complete zero-risk scan.
     */
    public TaintQueryResumeCursor getResumeCursor() {
        return resumeCursor;
    }
}
