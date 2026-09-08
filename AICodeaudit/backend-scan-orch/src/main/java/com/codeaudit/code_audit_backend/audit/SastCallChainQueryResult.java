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

    public SastCallChainQueryResult(List<Map<String, Object>> rows,
                                    boolean truncated,
                                    long matchingSinkCount,
                                    int rawPathCount,
                                    int returnedPathCount,
                                    int limit,
                                    int maxDepth,
                                    int sinkScanLimit) {
        this.rows = rows == null
                ? Collections.<Map<String, Object>>emptyList()
                : Collections.unmodifiableList(new ArrayList<Map<String, Object>>(rows));
        this.truncated = truncated;
        this.matchingSinkCount = matchingSinkCount;
        this.rawPathCount = Math.max(0, rawPathCount);
        this.returnedPathCount = Math.max(0, returnedPathCount);
        this.limit = Math.max(1, limit);
        this.maxDepth = Math.max(1, maxDepth);
        this.sinkScanLimit = Math.max(1, sinkScanLimit);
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
}
