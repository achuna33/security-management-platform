package com.codeaudit.javaanalysisworker.inspect;

import java.util.ArrayList;
import java.util.List;

public class InspectCpgResponse {
    private String entryName;
    private String language;
    private List<CpgNode> nodes = new ArrayList<CpgNode>();
    private List<CpgEdge> edges = new ArrayList<CpgEdge>();
    private Integer nodeCount;
    private Integer edgeCount;
    private Boolean parseError;
    private Boolean truncated;
    private String astText;

    public static class CpgNode {
        private String id;
        private String type;
        private String name;
        private String className;
        private Integer line;

        public String getId() {
            return id;
        }

        public void setId(String id) {
            this.id = id;
        }

        public String getType() {
            return type;
        }

        public void setType(String type) {
            this.type = type;
        }

        public String getName() {
            return name;
        }

        public void setName(String name) {
            this.name = name;
        }

        public String getClassName() {
            return className;
        }

        public void setClassName(String className) {
            this.className = className;
        }

        public Integer getLine() {
            return line;
        }

        public void setLine(Integer line) {
            this.line = line;
        }
    }

    public static class CpgEdge {
        private String type;
        private String sourceId;
        private String targetId;
        private String label;

        public String getType() {
            return type;
        }

        public void setType(String type) {
            this.type = type;
        }

        public String getSourceId() {
            return sourceId;
        }

        public void setSourceId(String sourceId) {
            this.sourceId = sourceId;
        }

        public String getTargetId() {
            return targetId;
        }

        public void setTargetId(String targetId) {
            this.targetId = targetId;
        }

        public String getLabel() {
            return label;
        }

        public void setLabel(String label) {
            this.label = label;
        }
    }

    public String getEntryName() {
        return entryName;
    }

    public void setEntryName(String entryName) {
        this.entryName = entryName;
    }

    public String getLanguage() {
        return language;
    }

    public void setLanguage(String language) {
        this.language = language;
    }

    public List<CpgNode> getNodes() {
        return nodes;
    }

    public void setNodes(List<CpgNode> nodes) {
        this.nodes = nodes;
    }

    public List<CpgEdge> getEdges() {
        return edges;
    }

    public void setEdges(List<CpgEdge> edges) {
        this.edges = edges;
    }

    public Integer getNodeCount() {
        return nodeCount;
    }

    public void setNodeCount(Integer nodeCount) {
        this.nodeCount = nodeCount;
    }

    public Integer getEdgeCount() {
        return edgeCount;
    }

    public void setEdgeCount(Integer edgeCount) {
        this.edgeCount = edgeCount;
    }

    public Boolean getParseError() {
        return parseError;
    }

    public void setParseError(Boolean parseError) {
        this.parseError = parseError;
    }

    public Boolean getTruncated() {
        return truncated;
    }

    public void setTruncated(Boolean truncated) {
        this.truncated = truncated;
    }

    public String getAstText() {
        return astText;
    }

    public void setAstText(String astText) {
        this.astText = astText;
    }
}
