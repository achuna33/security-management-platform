package com.codeaudit.javaanalysisworker.analysis;

import java.util.List;

public class TextArtifact {

    private final String path;
    private final List<String> lines;

    public TextArtifact(String path, List<String> lines) {
        this.path = path;
        this.lines = lines;
    }

    public String getPath() {
        return path;
    }

    public List<String> getLines() {
        return lines;
    }
}
