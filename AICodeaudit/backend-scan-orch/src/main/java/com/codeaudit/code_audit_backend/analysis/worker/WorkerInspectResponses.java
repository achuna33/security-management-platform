package com.codeaudit.code_audit_backend.analysis.worker;

import lombok.Data;

import java.util.ArrayList;
import java.util.List;

/**
 * worker-v2 {@code POST /worker/v2/inspect/*} 同步检视响应族
 * （代码审计页结构树/语法树/调用链路/属性图四 Tab；源码由 Server 读归档后内联下发）。
 *
 * <p>ast 形态对齐 go-analysis-worker 的 ast-dump 契约：语法错误同样走 200，
 * parseError=true + astText 为可读降级文本。</p>
 */
public final class WorkerInspectResponses {

    private WorkerInspectResponses() {
    }

    @Data
    public static class AstResponse {
        private String entryName;
        private String language;
        private String astText;
        private String parser;
        private Boolean parseError;
        private Boolean truncated;

        public boolean isParseError() {
            return Boolean.TRUE.equals(parseError);
        }
    }

    @Data
    public static class CallGraphResponse {
        private String entryName;
        private String language;
        private List<CallGraphNode> nodes = new ArrayList<CallGraphNode>();
        private List<CallGraphEdge> edges = new ArrayList<CallGraphEdge>();
        private String dotText;
        private Boolean parseError;
        private Boolean truncated;
        /** parseError=true 时的可读降级文本（与其他 inspect 端点同契约）。 */
        private String astText;

        public boolean isParseError() {
            return Boolean.TRUE.equals(parseError);
        }
    }

    @Data
    public static class CallGraphNode {
        private String id;
        private String name;
        private String kind;
        private String className;
        private Integer line;
        private Boolean external;
    }

    @Data
    public static class CallGraphEdge {
        private String from;
        private String to;
        private Integer line;
    }

    @Data
    public static class CpgResponse {
        private String entryName;
        private String language;
        private List<CpgNode> nodes = new ArrayList<CpgNode>();
        private List<CpgEdge> edges = new ArrayList<CpgEdge>();
        private Integer nodeCount;
        private Integer edgeCount;
        private Boolean parseError;
        private Boolean truncated;
        /** parseError=true 时的可读降级文本（与其他 inspect 端点同契约）。 */
        private String astText;

        public boolean isParseError() {
            return Boolean.TRUE.equals(parseError);
        }
    }

    @Data
    public static class CpgNode {
        private String id;
        private String type;
        private String name;
        private String className;
        private Integer line;
    }

    @Data
    public static class CpgEdge {
        private String type;
        private String sourceId;
        private String targetId;
        private String label;
    }
}
